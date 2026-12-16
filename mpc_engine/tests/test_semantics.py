"""MP-SPDZ köprüsünün sorgu anlamı testleri: MP-SPDZ gerekmez.

    python -I -m unittest discover -s integration_agent_node/mpc_engine/tests -p "test_semantics.py"

Köprü, ortak vektörlerdeki (integration_agent_node/query-semantics) sabitleri ve kuralları birebir kullanmalıdır.
Devrenin gerçek sonuçları test_parties.py ile motor imajında denetlenir.
"""
import importlib.util
import json
import os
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


if __name__ == "__main__":
    unittest.main()
