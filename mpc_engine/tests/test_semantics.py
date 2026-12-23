"""MP-SPDZ köprüsünün sorgu anlamı testleri: MP-SPDZ gerekmez.

    python -I -m unittest discover -s integration_agent_node/mpc_engine/tests -p "test_semantics.py"

Köprü, ortak vektörlerdeki (integration_agent_node/query-semantics) sabitleri ve kuralları birebir kullanmalıdır.
Devrenin gerçek sonuçları test_parties.py ile motor imajında denetlenir.
"""
import importlib.util
import json
import os
import shutil
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("mp_spdz_service", os.path.join(HERE, "..", "mp_spdz_service.py"))
svc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(svc)
with open(os.path.join(HERE, "..", "..", "query-semantics", "query-semantics.json"), encoding="utf-8") as fh:
    V = json.load(fh)


class SemanticsTest(unittest.TestCase):

    def test_version_and_constants(self):
        c = V["constants"]
        self.assertEqual(V["version"], svc.QUERY_SEMANTICS_VERSION)
        self.assertEqual(c["fixedScaleBits"], svc.FIXED_SCALE_BITS)
        self.assertEqual(int(c["ratioUndefinedValue"]), svc.RATIO_UNDEFINED)
        self.assertEqual(c["thresholdUndefinedResult"], svc.THRESHOLD_UNDEFINED)
        self.assertEqual(c["ratioThresholdScale"], svc.RATIO_THRESHOLD_SCALE)
        self.assertEqual({k: int(v) for k, v in c["inputBounds"].items()}, svc.INPUT_BOUNDS)
        self.assertEqual(c["maxProductParties"], svc.MAX_PRODUCT_PARTIES)
        self.assertEqual(int(c["commitmentOffset"]), svc.COMMITMENT_OFFSET)
        self.assertEqual(int(c["outputModulus"]["malicious-shamir"]), svc.BN254_PRIME)
        # Tüketici semi2k sonucunu 2^128'e göre açar; oran devresi 192 bitlik halkada da çalışsa sonuç aynıdır
        self.assertEqual(int(c["outputModulus"]["semi2k"]), 2 ** svc.RING_BITS)

    def test_engine_protocol_names(self):
        for p in V["parties"]:
            if p["engineProtocol"]:
                self.assertIn(p["engineProtocol"], svc.PROTO_BIN, p)
                self.assertEqual(p["engineProtocol"] == "semi2k", svc.is_ring_protocol(p["engineProtocol"]), p)

    def test_every_valid_compare_value_is_accepted(self):
        for t in V["thresholdValues"]:
            if t["valid"]:
                q = svc.parse_query({"operation": t["operation"], "outputMode": "THRESHOLD", "comparator": ">=",
                                     "compareValue": t["compareValue"]})
                self.assertEqual(int(t["compareValue"]), q["compareValue"], t)
                if 2 <= t["parties"] and (t["operation"] != "PRODUCT" or t["parties"] <= svc.MAX_PRODUCT_PARTIES):
                    svc.check_compare_value(q, t["parties"])
                    limbs = svc.limit_limbs(q["compareValue"])
                    v = 0
                    for l in limbs:
                        self.assertTrue(0 <= l < 2 ** svc.MASK_LIMB_BITS, t)
                        v = v * 2 ** svc.MASK_LIMB_BITS + l
                    self.assertEqual(q["compareValue"], v - svc.LIMIT_OFFSET, t)

    def test_product_threshold_follows_the_number_of_institutions(self):
        # Geçerli biçimde ama o kurum sayısı için aralık dışında olan çarpım eşikleri motorda da reddedilir
        for t in V["thresholdValues"]:
            if t["operation"] == "PRODUCT" and not t["valid"] and 2 <= t["parties"] <= svc.MAX_PRODUCT_PARTIES:
                if not t["value"].lstrip("-").isdigit():
                    continue  # biçim hatası: ajan ve Query-to-Crypto reddeder, motora yalnızca tam sayı gelir
                c = int(t["value"])
                q = {"operation": "PRODUCT", "output": "THRESHOLD", "compareValue": c}
                with self.assertRaises(ValueError, msg=str(t)):
                    svc.check_compare_value(q, t["parties"])
        self.assertEqual(V["constants"]["integerThresholdBound"], str(svc.INTEGER_THRESHOLD_BOUND))

    def test_every_result_shape_generates_a_circuit(self):
        for r in V["results"]:
            n = max(len(r["values"]), 2)
            body = {"operation": r["operation"], "outputMode": r["outputMode"], "comparator": r.get("comparator"),
                    "compareValue": r.get("compareValue", 0)}
            for ring in (True, False):
                q = svc.parse_query(dict(body, inputCheck=not ring))
                if ring and n > 2:
                    continue
                source = svc.masked_circuit_source(n, ring, q)
                self.assertIn(svc.RESULT_TAG, source, r)
                if r["outputMode"] == "THRESHOLD":
                    self.assertIn(svc.LIMIT_REJECTED_TAG, source, r)
                    if r["operation"] == "RATIO":
                        self.assertNotIn("sfix", source, "oran eşiği bölmesiz, kesin karşılaştırılır")
                if not ring:
                    self.assertLess(svc.comparison_bits(q, n) + 40, svc.BN254_PRIME.bit_length(), r)

    def test_comparison_fits_the_largest_inputs(self):
        sum_q = {"operation": "SUM", "output": "THRESHOLD"}
        for n in (2, 3, 10, 100):
            self.assertGreater(2 ** (svc.comparison_bits(sum_q, n) - 1), n * svc.INPUT_BOUNDS["SUM"] + 2 ** 62)
        prod_q = {"operation": "PRODUCT", "output": "THRESHOLD"}
        self.assertGreater(2 ** (svc.comparison_bits(prod_q, svc.MAX_PRODUCT_PARTIES) - 1),
                           svc.INPUT_BOUNDS["PRODUCT"] ** svc.MAX_PRODUCT_PARTIES)

    def test_rejection_tags_name_the_parties(self):
        with self.assertRaisesRegex(svc.InputRejected, "farklı olanlar: 2, 3"):
            svc.parse_result("%s 0 1 1" % svc.LIMIT_REJECTED_TAG)
        with self.assertRaisesRegex(svc.InputRejected, "Taraf 2 girdisi"):
            svc.parse_result("%s 0 1 0" % svc.INPUT_REJECTED_TAG)
        self.assertEqual(42, svc.parse_result("x\n%s42" % svc.RESULT_TAG))


class LifecycleTest(unittest.TestCase):
    """İptal ve süre sınırı: anahtarlar diskte kalmaz, iptal edilen iş yeniden çalışmaz."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.saved = svc.JOBS_DIR
        svc.JOBS_DIR = self.tmp

    def tearDown(self):
        svc.JOBS_DIR = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)
        svc.ABORTED.clear()

    def job(self, name, deadline=None):
        data = os.path.join(self.tmp, name, "Player-Data")
        os.makedirs(data)
        open(os.path.join(data, "P0.key"), "w").write("gizli")
        if deadline is not None:
            open(os.path.join(self.tmp, name, "deadline"), "w").write(str(int(deadline)))
        return os.path.join(self.tmp, name)

    def test_abort_deletes_the_job_keys_and_remembers_the_job(self):
        path = self.job("q-a", time.time() + 300)
        self.assertFalse(svc.abort_job("q-a"), "çalışan süreç yoktu")
        self.assertFalse(os.path.exists(path))
        self.assertTrue(svc.is_aborted("q-a"))
        self.assertFalse(svc.is_aborted("q-b"))
        svc.abort_job("q-a")  # tekrarlanabilir
        with self.assertRaises(ValueError):
            svc.abort_job("../etc")

    def test_purge_follows_the_deadline(self):
        past = self.job("q-past", time.time() - 120)
        future = self.job("q-future", time.time() + 300)
        unknown = self.job("q-unknown")
        svc.purge_stale_jobs()
        self.assertFalse(os.path.exists(past), "süre sınırı geçmiş işin anahtarları silinir")
        self.assertTrue(os.path.exists(future))
        self.assertTrue(os.path.exists(unknown), "sınırı yazılmamış yeni klasör bir saat bekler")

    def test_expired_deadline_is_refused(self):
        with self.assertRaises(svc.JobAborted):
            svc.seconds_left(time.time() - 1)
        self.assertGreater(svc.seconds_left(time.time() + 30), 25)


if __name__ == "__main__":
    unittest.main()
