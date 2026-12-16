"""Gerçek MP-SPDZ taraflarıyla uçtan uca devre testi: motor imajının içinde, ağsız çalışır.

    cd integration_agent_node
    docker run --rm --network none \
        -v "$PWD/mpc_engine/mp_spdz_service.py:/app/mp-spdz/mp_spdz_service.py:ro" \
        -v "$PWD/mpc_engine/poseidon_t3.json:/app/mp-spdz/poseidon_t3.json:ro" \
        -v "$PWD/mpc_engine/tests:/e/mpc_engine/tests:ro" \
        -v "$PWD/query-semantics:/e/query-semantics:ro" \
        --entrypoint python3 verimarket-mp-spdz:latest -I /e/mpc_engine/tests/test_parties.py

Ortak vektörlerdeki (query-semantics.json) her sonuç, iki kurumda semi2k ile ve üç veya daha çok kurumda Shamir + taahhüt
kontrolüyle hesaplanır; tüketicinin yaptığı gibi maskeler çıkarılıp sonuç vektörle karşılaştırılır. Kurumların her biri ayrı
klasörde çalışır (ayrı makinelerde olduğu gibi). Ayrıca eşik yalanı ve bozuk taahhüt reddedilmelidir.
"""
import json
import os
import random
import sys
import threading
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("MP_SPDZ_HOME", "/app/mp-spdz"))
import mp_spdz_service as svc  # noqa: E402

with open(os.path.join(HERE, "..", "..", "query-semantics", "query-semantics.json"), encoding="utf-8") as fh:
    V = json.load(fh)
P = svc.BN254_PRIME
TOLERANCE = V["constants"]["ratioValueTolerance"]


def poseidon2(a, b):
    C = [int(x) for x in svc.POSEIDON["C"]]
    M = [[int(x) for x in row] for row in svc.POSEIDON["M"]]
    rf, rp = svc.POSEIDON["roundsFull"], svc.POSEIDON["roundsPartial"]
    st = [0, a % P, b % P]
    for r in range(rf + rp):
        st = [(s + C[r * 3 + i]) % P for i, s in enumerate(st)]
        if r < rf // 2 or r >= rf // 2 + rp:
            st = [pow(s, 5, P) for s in st]
        else:
            st[0] = pow(st[0], 5, P)
        st = [sum(M[i][j] * st[j] for j in range(3)) % P for i in range(3)]
    return st[0]


_port = [16000]


def run(protocol, q, values, denominators, limits, bad_commit_party=None):
    """limits[i]: i. tarafın girdiği karşılaştırma değeri. Taraf başına açılmış sonuç (işaretli) ya da istisna döner."""
    n = len(values)
    ring = svc.is_ring_protocol(protocol)
    binary = svc.find_binary(protocol)
    _port[0] += 20
    job = "t" + uuid.uuid4().hex[:12]
    datas = [svc.job_data_dir("%s-p%d" % (job, pid)) for pid in range(n)]
    certs = {pid: svc.prepare_job_cert(datas[pid], pid) for pid in range(n)}
    svc.ensure_masked_compiled(n, protocol, q)
    corrupt = 0 if ring else svc.corruption_bound((n - 1) // 2 + 1, n)
    masks = [random.getrandbits(186 if ring else 310) for _ in range(n)]
    cols = 2 if q["operation"] == "RATIO" else 1
    salts, commitments = [], []
    if q["inputCheck"]:
        salts = [[random.randrange(P) for _ in range(cols)] for _ in range(n)]
        own = [[values[i]] + ([denominators[i]] if cols == 2 else []) for i in range(n)]
        commitments = [[poseidon2(own[i][c] + svc.COMMITMENT_OFFSET, salts[i][c]) for c in range(cols)] for i in range(n)]
        if bad_commit_party is not None:
            commitments[bad_commit_party][0] = (commitments[bad_commit_party][0] + 1) % P
    out = [None] * n

    def party(pid):
        try:
            out[pid] = svc.run_masked_party(binary, protocol, datas[pid], pid, n, corrupt, values[pid], denominators[pid],
                                            masks[pid], dict(q, compareValue=limits[pid]), ["127.0.0.1"] * n, certs, _port[0],
                                            salts[pid] if salts else (), commitments)
        except Exception as e:  # noqa: BLE001
            out[pid] = e

    threads = [threading.Thread(target=party, args=(pid,)) for pid in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # Tüketici gibi aç: semi2k 2^128'e, alan ise asala göre; yarıdan büyükse negatif
    modulus = (1 << 128) if ring else svc.field_prime(q)
    opened = []
    for o in out:
        if isinstance(o, int):
            v = (o - sum(masks)) % modulus
            opened.append(v - modulus if v > modulus // 2 else v)
        else:
            opened.append(o)
    return opened


FAILS = []
COUNT = [0]


def check(name, got, expect, tolerance=0):
    COUNT[0] += 1
    if isinstance(expect, int):
        ok = all(isinstance(g, int) and abs(g - expect) <= tolerance for g in got)
    else:
        ok = all(isinstance(g, svc.InputRejected) and expect in str(g) for g in got)
    shown = [str(g)[:90] if isinstance(g, Exception) else g for g in got]
    print("%-4s %-70s %s" % ("OK" if ok else "FAIL", name[:70], shown if not ok else shown[0]))
    if not ok:
        FAILS.append(name)


def query(r, input_check):
    return svc.parse_query({"operation": r["operation"], "outputMode": r["outputMode"], "comparator": r.get("comparator"),
                            "compareValue": r.get("compareValue", 0), "inputCheck": input_check})


def padded(r, n):
    pad = 1 if r["operation"] == "PRODUCT" else 0
    values = [int(v) for v in r["values"]] + [pad] * (n - len(r["values"]))
    dens = [int(d) for d in r.get("denominators", [])] + [0] * (n - len(r.get("denominators", [])))
    return values, (dens if r["operation"] == "RATIO" else [0] * n)


for r in V["results"]:
    expect = int(r["result"])
    tolerance = TOLERANCE if r["operation"] == "RATIO" and r["outputMode"] == "VALUE" and expect != svc.RATIO_UNDEFINED else 0
    label = "%s %s %s %s %s/%s" % (r["operation"], r["outputMode"], r.get("comparator", ""), r.get("thresholdValue", ""),
                                   ",".join(x[:6] for x in r["values"]), ",".join(x[:6] for x in r.get("denominators", [])))
    cv = int(r.get("compareValue", 0))
    if len(r["values"]) <= 2:
        values, dens = padded(r, 2)
        check("semi2k  " + label, run("semi2k", query(r, False), values, dens, [cv] * 2), expect, tolerance)
    values, dens = padded(r, max(3, len(r["values"])))
    check("shamir  " + label, run("malicious-shamir", query(r, True), values, dens, [cv] * len(values)), expect, tolerance)

# Saldırılar: tek bir taraf eşiği değiştiremez, taahhüdüne ait olmayan değer giremez
ratio_thr = {"operation": "RATIO", "outputMode": "THRESHOLD", "comparator": ">=", "compareValue": "1000"}
q = svc.parse_query(dict(ratio_thr, inputCheck=True))
check("shamir  1. taraf eşiği değiştirir", run("malicious-shamir", q, [1, 0, 0], [10, 0, 0], [0, 1000, 1000]), "farklı olanlar: 2, 3")
check("shamir  3. taraf eşiği değiştirir", run("malicious-shamir", q, [1, 0, 0], [10, 0, 0], [1000, 1000, 1]), "farklı olanlar: 3")
check("shamir  bozuk taahhüt", run("malicious-shamir", q, [1, 0, 0], [10, 0, 0], [1000] * 3, bad_commit_party=1), "Taraf 2 girdisi")
q = svc.parse_query(dict(ratio_thr, inputCheck=False))
check("semi2k  1. taraf eşiği değiştirir", run("semi2k", q, [1, 0], [10, 0], [0, 1000]), "farklı olanlar: 2")

# Yaşam döngüsü: bir taraf hiç gelmezse diğerleri iptalle ya da süre sınırıyla hemen durur, anahtarları silinir.
# (İptal ve süre sınırı olmasaydı MP-SPDZ eksik tarafı 60 sn bekler, süreç ve anahtarlar kalırdı.)
import time  # noqa: E402


def run_without_party(missing, abort_after=None, deadline_in=None, abort_first=False):
    q = svc.parse_query({"operation": "SUM", "outputMode": "VALUE", "inputCheck": False})
    n, binary = 3, svc.find_binary("malicious-shamir")
    _port[0] += 20
    job = "t" + uuid.uuid4().hex[:12]
    ids = ["%s-p%d" % (job, pid) for pid in range(n)]
    deadline = time.time() + (deadline_in or 600)
    datas = [svc.job_data_dir(ids[pid], deadline) for pid in range(n)]
    certs = {pid: svc.prepare_job_cert(datas[pid], pid) for pid in range(n)}
    svc.ensure_masked_compiled(n, "malicious-shamir", q)
    if abort_first:
        for pid in range(n):
            svc.abort_job(ids[pid])
    out, ended = [None] * n, [None] * n

    def party(pid):
        try:
            out[pid] = svc.run_masked_party(binary, "malicious-shamir", datas[pid], pid, n, 1, 5, 0, 7, q, ["127.0.0.1"] * n,
                                            certs, _port[0], (), (), int(deadline))
        except Exception as e:  # noqa: BLE001
            out[pid] = e
        ended[pid] = time.time()

    present = [pid for pid in range(n) if pid != missing]
    threads = [threading.Thread(target=party, args=(pid,)) for pid in present]
    started = time.time()
    for t in threads:
        t.start()
    if abort_after is not None:
        time.sleep(abort_after)
        for pid in present:
            svc.abort_job(ids[pid])
    for t in threads:
        t.join()
    took = max(ended[pid] for pid in present) - started
    gone = all(not os.path.exists(os.path.dirname(datas[pid])) for pid in present) if (abort_after is not None or abort_first) else True
    return [out[pid] for pid in present], took, gone


for label, kwargs, limit in [("iptal: 3. taraf gelmedi, 2 sn sonra iptal", dict(missing=2, abort_after=2), 6),
                             ("süre sınırı: 3. taraf gelmedi, sınır 4 sn", dict(missing=2, deadline_in=4), 8),
                             ("iptalden sonra gelen çalıştırma", dict(missing=None, abort_first=True), 3)]:
    got, took, gone = run_without_party(**kwargs)
    COUNT[0] += 1
    ok = all(isinstance(g, svc.JobAborted) for g in got) and took < limit and gone
    print("%-4s %-70s %.1f sn, anahtarlar silindi=%s, %s" % ("OK" if ok else "FAIL", label, took, gone, str(got[0])[:60]))
    if not ok:
        FAILS.append(label)

print("\n%d durum, %s" % (COUNT[0], "BAŞARISIZ: %s" % FAILS if FAILS else "hepsi geçti"))
sys.exit(1 if FAILS else 0)
