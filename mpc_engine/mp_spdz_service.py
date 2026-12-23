#!/usr/bin/env python3
"""
Ayrotek Veri Marketi - MP-SPDZ Engine Service Bridge
Bu servis, C++/Python MP-SPDZ kütüphanesini HTTP REST API üzerinden
Spring Boot Coordinator ve Kurum Ajanlarına bağlayan hafif köprü katmandır.
"""

import hashlib
import http.server
import json
import os
import re
import shutil
import sys
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlparse

PORT = int(os.environ.get("MP_SPDZ_PORT", 50051))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MPSPDZ_HOME = os.environ.get("MP_SPDZ_HOME", BASE_DIR)
RESULT_TAG = "AYROTEK_VERIMARKET_MPC_RESULT:"
JOBS_DIR = os.environ.get("MP_SPDZ_JOBS_DIR", os.path.join(tempfile.gettempdir(), "mpc-jobs"))
BIND_ADDRESS = os.environ.get("MP_SPDZ_BIND", "127.0.0.1")
PARTY_TIMEOUT = int(os.environ.get("MP_SPDZ_PARTY_TIMEOUT", 180))
COMPILE_LOCK = threading.Lock()
# Çalışan taraf süreçleri ve iptal edilen işler: iptal, işin sürecini öldürür; geç gelen hazırlık/çalıştırma reddedilir
JOBS_LOCK = threading.Lock()
RUNNING = {}   # jobId -> subprocess.Popen
ABORTED = {}   # jobId -> hatırlanma bitişi (epoch sn)
ABORT_MEMORY_SECONDS = 3600
COMPILE_TIMEOUT = 120
PROTO_BIN = {"malicious-shamir": "malicious-shamir-party.x", "semi2k": "semi2k-party.x"}

def find_binary(protocol):
    if protocol not in PROTO_BIN:
        return None
    path = os.path.join(MPSPDZ_HOME, PROTO_BIN[protocol])
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None

def is_ring_protocol(protocol):
    return protocol == "semi2k"

def ring_bits(q):
    """Halka protokolünde devrenin derlendiği ve çalıştığı halka; ikisi aynı olmalı."""
    return RATIO_RING_BITS if q["operation"] == "RATIO" else RING_BITS

def corruption_bound(threshold, n):
    """API'deki threshold, yeniden yapılandırma eşiğidir (t); MP-SPDZ'nin -T değeri ise bozulabilecek taraf sayısıdır (t-1).
    Shamir çarpması için 2T < N şarttır."""
    corrupt = threshold - 1
    if corrupt < 1 or 2 * corrupt >= n:
        raise ValueError("%d taraf için geçersiz eşik: %d (izin verilen en fazla %d)" % (n, threshold, (n - 1) // 2 + 1))
    return corrupt

def parse_result(text):
    for line in text.splitlines():
        if LIMIT_REJECTED_TAG in line:
            flags = line.split(LIMIT_REJECTED_TAG, 1)[1].split()
            parties = [str(i + 1) for i, f in enumerate(flags) if f != "0"]
            raise InputRejected("Taraflar devreye aynı eşik değerini girmedi (1. taraftan farklı olanlar: %s); sonuç açılmadı."
                                % ", ".join(parties))
        if INPUT_REJECTED_TAG in line:
            flags = line.split(INPUT_REJECTED_TAG, 1)[1].split()
            parties = [str(i + 1) for i, f in enumerate(flags) if f != "0"]
            raise InputRejected("Taraf %s girdisi yayınladığı taahhüde ait değil; sonuç açılmadı." % ", ".join(parties))
        if RESULT_TAG in line:
            return int(line.split(RESULT_TAG, 1)[1].strip())
    return None

class JobAborted(Exception):
    """İş koordinatör tarafından iptal edildi ya da süre sınırını aştı."""


def seconds_left(deadline):
    """İşin süre sınırına kalan saniye; dolduysa JobAborted."""
    left = int(deadline) - int(time.time())
    if left <= 0:
        raise JobAborted("İş süre sınırını aştı; sonuç üretilmedi.")
    return left


def is_aborted(job_id):
    now = time.time()
    with JOBS_LOCK:
        for jid in [j for j, until in ABORTED.items() if until < now]:
            del ABORTED[jid]
        return job_id in ABORTED


def abort_job(job_id):
    """İşi iptal eder: süreci öldürür, klasörünü (anahtarlar, girdiler) siler. Tekrarlanabilir."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(job_id)):
        raise ValueError("Geçersiz jobId")
    with JOBS_LOCK:
        ABORTED[job_id] = time.time() + ABORT_MEMORY_SECONDS
        proc = RUNNING.get(job_id)
    killed = False
    if proc is not None and proc.poll() is None:
        proc.kill()
        killed = True
    shutil.rmtree(os.path.join(JOBS_DIR, job_id), ignore_errors=True)
    return killed


class InputRejected(Exception):
    """Bir kurumun MPC girdisi yayınladığı taahhütle ya da imzalanan eşikle uyuşmadı: devre sonucu açmadı."""


def job_data_dir(job_id, deadline=None):
    """Her iş kendi Player-Data klasöründe çalışır: anahtarlar ve girdiler işler arasında karışmaz.
    MP-SPDZ, Player-Data ve Programs yollarını çalışma dizinine göre arar. Süre sınırı klasöre yazılır: sınır geçince
    klasör (iş anahtarları dahil) temizlikte silinir."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(job_id)):
        raise ValueError("Geçersiz jobId")
    purge_stale_jobs()
    job_dir = os.path.join(JOBS_DIR, job_id)
    if deadline is not None:
        os.makedirs(job_dir, mode=0o700, exist_ok=True)
        with open(os.path.join(job_dir, "deadline"), "w") as fh:
            fh.write(str(int(deadline)))
    data = os.path.join(job_dir, "Player-Data")
    os.makedirs(data, mode=0o700, exist_ok=True)
    programs = os.path.join(job_dir, "Programs")
    if not os.path.islink(programs):
        os.symlink(os.path.join(MPSPDZ_HOME, "Programs"), programs)
    return data

def purge_stale_jobs(max_age_seconds=3600, grace_seconds=60):
    """Yarım kalan işlerin anahtar ve girdilerini diskte bırakma: süre sınırı geçmiş (ya da sınırı yazılmamış ve bir saatten
    eski) klasörler silinir. Eşzamanlı işler kendi klasörlerini bu tarama sırasında silebilir: kaybolan klasör atlanır."""
    try:
        names = os.listdir(JOBS_DIR)
    except FileNotFoundError:
        return
    now = time.time()
    for name in names:
        path = os.path.join(JOBS_DIR, name)
        try:
            with open(os.path.join(path, "deadline")) as fh:
                stale = int(fh.read().strip()) + grace_seconds < now
        except (FileNotFoundError, NotADirectoryError, ValueError):
            try:
                stale = now - os.path.getmtime(path) > max_age_seconds
            except FileNotFoundError:
                continue
        if stale:
            shutil.rmtree(path, ignore_errors=True)

def prepare_job_cert(data, pid):
    pem = os.path.join(data, "P%d.pem" % pid)
    if not os.path.isfile(pem):
        subprocess.run(["openssl", "req", "-newkey", "rsa", "-nodes", "-x509", "-out", pem,
                        "-keyout", os.path.join(data, "P%d.key" % pid), "-subj", "/CN=P%d" % pid],
                       check=True, capture_output=True, timeout=60)
    with open(pem) as fh:
        return fh.read()

RESULT_FIELD_PRIME = 2 ** 255 - 19
RING_BITS = 128
# Oran bölmesi (62 bit sabit nokta) halkada en az 134 bit ister: oran 2 kurumda 192 bitlik halkada çalışır.
# Sonuç + maske 2^188'in altında kaldığından halkada taşmaz; tüketici maskeyi çıkarıp 2^128'e göre indirdiğinde
# 128 bitlik halkadaki sonucun aynısını bulur. Koordinatör ve tarayıcı bu yüzden değişmez.
RATIO_RING_BITS = 192
MASK_LIMB_BITS = 62  # MP-SPDZ metin girdisi işaretli 64 bit; büyük maske parçalar halinde okunur
MASK_LIMBS = {True: 3, False: 5}  # halka 128 veya 192 bit, alan 255 bit: maske sonucu istatistiksel olarak gizler
# Sorgu anlamı (qs3): Query-to-Crypto, koordinatör, ajan ve tarayıcıyla aynı kurallar. Hepsi
# ../query-semantics/query-semantics.json vektörlerini birebir üretmelidir (tests/test_semantics.py, tests/test_parties.py).
QUERY_SEMANTICS_VERSION = "qs3"
# Oran eşiği bölünmeden, kesin karşılaştırılır: pay x 10^4 ile karşılaştırma değeri (eşik x 10^4) x payda.
RATIO_THRESHOLD_SCALE = 10 ** 4
THRESHOLD_UNDEFINED = 2  # eşik sorgusunda "payda sıfır" cevabı (0 hayır, 1 evet)
# Oran değeri 24 kesir bitiyle hesaplanır: son bitteki ±1 sapma (≈6e-8) dört ondalıklı gösterime neredeyse hiç yansımaz.
# Toplam bit: kurum girdisi < 2^33 olduğundan pay ve payda < 2^37; 37 + 24 + 1 = 62 bit, -F 64 içinde kalır.
FIXED_SCALE_BITS = 24
FIXED_TOTAL_BITS = 62
RATIO_UNDEFINED = 2 ** 62  # oran çıktısında "payda sıfır" işareti; geçerli sonuç (< 2^61) aralığının dışındadır
INPUT_BOUNDS = {"SUM": 2 ** 62, "PRODUCT": 2 ** 40, "RATIO": 2 ** 33}
MAX_PRODUCT_PARTIES = 5  # 40 bit * 5 = 200 bit; karşılaştırma -F 200 ile çalışır
INTEGER_THRESHOLD_BOUND = 10 ** 18  # toplam eşiği ve çarpım eşiğinin alt sınırı (|eşik| < 10^18)
# Karşılaştırma değeri devreye 62 bitlik parçalarla, ofsetle negatif olmayan sayı olarak girer: çarpım eşiği 2^200'e kadar çıkar.
LIMIT_LIMBS = 4
LIMIT_OFFSET = 1 << 201
assert LIMIT_OFFSET % (1 << RATIO_RING_BITS) == 0 and LIMIT_OFFSET % (1 << RING_BITS) == 0
COMPARATORS = {">", ">=", "<", "<="}

# Girdi tutarlılığı kontrolü: her kurumun MPC girdisi, yayınladığı Poseidon taahhüdüne ait olmalıdır.
# Taahhüt BN254 skaler alanında olduğu için kontrollü devre bu alanda çalışır (yalnızca Shamir; halka protokolünde yapılamaz).
BN254_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617
COMMITMENT_OFFSET = 1 << 63  # zkp_anoncreds/predicate-proof-service.ts ile aynı: taahhüt Poseidon(değer + 2^63, tuz)
BIG_LIMBS = 5  # 254 bitlik tuz ve taahhütler 62 bitlik parçalarla girilir
INPUT_REJECTED_TAG = "AYROTEK_VERIMARKET_INPUT_REJECTED:"
LIMIT_REJECTED_TAG = "AYROTEK_VERIMARKET_LIMIT_REJECTED:"
with open(os.path.join(BASE_DIR, "poseidon_t3.json")) as _fh:
    POSEIDON = json.load(_fh)


def compare_bound(op, n):
    """Karşılaştırma değerinin mutlak sınırı (hariç). Toplamda 10^18, çarpımda max(10^18, 2^40^n): n kurumun olabilecek en büyük
    çarpımı. Oranda karşılaştırma değeri eşik x 10^4'tür (en fazla 15 basamak); 2^62 sınırı devre genişliği içindir."""
    if op == "PRODUCT":
        if not 1 <= n <= MAX_PRODUCT_PARTIES:
            raise ValueError("Çarpım en fazla %d kurumla yapılabilir." % MAX_PRODUCT_PARTIES)
        return max(INTEGER_THRESHOLD_BOUND, INPUT_BOUNDS["PRODUCT"] ** n)
    return INTEGER_THRESHOLD_BOUND if op == "SUM" else 2 ** 62


def check_compare_value(q, n):
    if q["output"] == "THRESHOLD" and abs(q["compareValue"]) >= compare_bound(q["operation"], n):
        raise ValueError("Eşik değeri %d kurum için izin verilen aralığın dışında." % n)


def limit_limbs(c):
    """Karşılaştırma değeri + ofset, en anlamlı parça önce; devre ofseti geri çıkarır."""
    v = c + LIMIT_OFFSET
    if not 0 <= v < (1 << (MASK_LIMB_BITS * LIMIT_LIMBS)):
        raise ValueError("Eşik değeri izin verilen aralığın dışında.")
    return [(v >> (MASK_LIMB_BITS * k)) & (2 ** MASK_LIMB_BITS - 1) for k in reversed(range(LIMIT_LIMBS))]


def parse_query(body):
    """İşlem türü ve çıktı biçimi. Devre kaynağına yalnızca doğrulanmış değerler girer."""
    op = str(body.get("operation", "SUM"))
    output = str(body.get("outputMode", "VALUE"))
    if op not in INPUT_BOUNDS:
        raise ValueError("Desteklenmeyen işlem: %s" % op)
    if output not in ("VALUE", "THRESHOLD"):
        raise ValueError("Desteklenmeyen çıktı: %s" % output)
    comparator, compare_value = None, 0
    if output == "THRESHOLD":
        comparator = str(body.get("comparator"))
        if comparator not in COMPARATORS:
            raise ValueError("Desteklenmeyen karşılaştırma: %s" % comparator)
        compare_value = int(body.get("compareValue", 0))
        if abs(compare_value) >= compare_bound(op, MAX_PRODUCT_PARTIES):
            raise ValueError("Eşik değeri izin verilen aralığın dışında.")
    return {"operation": op, "output": output, "comparator": comparator, "compareValue": compare_value,
            "inputCheck": bool(body.get("inputCheck", False))}


def field_prime(q):
    return BN254_PRIME if q["inputCheck"] else RESULT_FIELD_PRIME


def input_check_source(n, q):
    """Her kurumun değeri (ve oranda paydası) ile tuzundan Poseidon hesaplanır ve yayınlanmış taahhütle karşılaştırılır.
    Taahhüt listesini her kurum kendi kopyasından girer: listeyi tek bir taraf belirleyemez. Uyuşmazlıkta sonuç açılmaz."""
    cols = 2 if q["operation"] == "RATIO" else 1
    rounds_f, rounds_p = POSEIDON["roundsFull"], POSEIDON["roundsPartial"]
    width = n * cols  # her kurumun her sütunu için bir Poseidon: hepsi tek vektörde, aynı turda hesaplanır
    # Turlar derlemede açılmaz, çalışma anında döner: program küçük kalır ve derleme kısalır.
    # Hesaplanan Poseidon, gizli ve açılan değerler eskisiyle aynıdır; değişen yalnızca yazılıştır.
    return [
        "W = %d" % width,
        "PC = cint.Array(%d * W)" % len(POSEIDON["C"]),
        "for _k, _c in enumerate([%s]):" % ", ".join(POSEIDON["C"]),
        "    for _w in range(W):",
        "        PC[_k * W + _w] = cint(_c)",
        "PM = cint.Array(9 * W)",
        "for _k, _c in enumerate([%s]):" % ", ".join(e for row in POSEIDON["M"] for e in row),
        "    for _w in range(W):",
        "        PM[_k * W + _w] = cint(_c)",
        "def read_big(i):",
        "    v = sint.get_input_from(i)",
        "    for _ in range(%d):" % (BIG_LIMBS - 1),
        "        v = v * %d + sint.get_input_from(i)" % (1 << MASK_LIMB_BITS),
        "    return v",
        "salt = [[read_big(i) for c in range(%d)] for i in range(%d)]" % (cols, n),
        "pub = [[[read_big(j) for c in range(%d)] for i in range(%d)] for j in range(%d)]" % (cols, n, n),
        "inputs = [a, b] if %d == 2 else [a]" % cols,
        "S = [sint.Array(W) for _ in range(3)]",
        "for i in range(%d):" % n,
        "    for c in range(%d):" % cols,
        "        S[0][i * %d + c] = sint(0)" % cols,
        "        S[1][i * %d + c] = inputs[c][i] + cint(%d)" % (cols, COMMITMENT_OFFSET),
        "        S[2][i * %d + c] = salt[i][c]" % cols,
        "def sbox(x):",
        "    x2 = x * x",
        "    return x2 * x2 * x",
        "def poseidon_round(rr, full):",
        "    st = [S[k].get_vector() + PC.get_vector(base=(rr * 3 + k) * W, size=W) for k in range(3)]",
        "    if full:",
        "        st = [sbox(e) for e in st]",
        "    else:",
        "        st[0] = sbox(st[0])",
        "    for k in range(3):",
        "        S[k].assign_vector(sum(PM.get_vector(base=(k * 3 + m) * W, size=W) * st[m] for m in range(3)))",
        "@for_range(%d)" % (rounds_f // 2),
        "def _(rr):",
        "    poseidon_round(rr, True)",
        "@for_range(%d)" % rounds_p,
        "def _(rr):",
        "    poseidon_round(rr + %d, False)" % (rounds_f // 2),
        "@for_range(%d)" % (rounds_f // 2),
        "def _(rr):",
        "    poseidon_round(rr + %d, True)" % (rounds_f // 2 + rounds_p),
        # Her kurumun hash'i, n kurumun girdiği n kopya taahhütle tek turda karşılaştırılır.
        # Açılan yalnızca (hash - taahhüt) * rastgele: eşitse 0, değilse anlamsız bir sayı.
        "D = sint.Array(%d * W)" % n,
        "for j in range(%d):" % n,
        "    for i in range(%d):" % n,
        "        for c in range(%d):" % cols,
        "            D[j * W + i * %d + c] = S[0][i * %d + c] - pub[j][i][c]" % (cols, cols),
        "R = cint.Array(%d * W)" % n,
        "R.assign_vector((D.get_vector() * sint.get_random(size=%d * W)).reveal())" % n,
        "bad = [cint(0) for _ in range(%d)]" % n,
        "for j in range(%d):" % n,
        "    for i in range(%d):" % n,
        "        for c in range(%d):" % cols,
        "            bad[i] = bad[i] + (R[j * W + i * %d + c] != 0)" % cols,
        "total_bad = sum(bad)",
    ]


def masked_circuit_source(n, ring, q):
    op = q["operation"]
    lines = ["a = [sint.get_input_from(i) for i in range(%d)]" % n]
    if op == "RATIO":
        lines.append("b = [sint.get_input_from(i) for i in range(%d)]" % n)
    threshold = q["output"] == "THRESHOLD"
    if threshold:
        # Eşik devreye gömülmez: her yeni eşikte yeniden derleme olmaz. Her taraf, imzaladığı eşikten kendi hesapladığı
        # karşılaştırma değerini girer; değerler açılıp karşılaştırılır. Tek bir taraf eşiği değiştirip cevabı çeviremez:
        # farklı bir değer girerse sonuç açılmaz. Eşik gizli değildir, kurumların hepsi onu imzalar.
        lines += ["def read_limit(i):",
                  "    v = sint.get_input_from(i)",
                  "    for _ in range(%d):" % (LIMIT_LIMBS - 1),
                  "        v = v * %d + sint.get_input_from(i)" % (1 << MASK_LIMB_BITS),
                  # Halkada (2^128 veya 2^192) ofset 2^201 sıfıra denktir: parçaların toplamı zaten c mod 2^k'dır
                  "    return v" if ring else "    return v - %d" % LIMIT_OFFSET,
                  "limits = [read_limit(i) for i in range(%d)]" % n,
                  "opened_limits = [x.reveal() for x in limits]",
                  "limit_bad = [cint(0)] + [(opened_limits[i] != opened_limits[0]) for i in range(1, %d)]" % n,
                  "total_limit_bad = sum(limit_bad)",
                  "limit = opened_limits[0]"]
    lines += ["def read_mask(i):",
              "    m = sint.get_input_from(i)",
              "    for _ in range(%d):" % (MASK_LIMBS[ring] - 1),
              "        m = m * %d * %d + sint.get_input_from(i)" % (2 ** 31, 2 ** 31),
              "    return m",
              "mask = sum(read_mask(i) for i in range(%d))" % n]
    if op == "SUM":
        lines.append("r = sum(a)")
    elif op == "PRODUCT":
        lines += ["r = a[0]", "for x in a[1:]:", "    r = r * x"]
    elif threshold:
        # Oran eşiği: bölme yok. pay/payda ? c/10^4  <=>  (pay x 10^4 - c x payda) x işaret(payda) ? 0 (kesin)
        lines += ["num = sum(a)",
                  "den = sum(b)",
                  "zero = (den == 0)",
                  "negative = (den < 0)",
                  "d = (num * %d - limit * den) * (1 - 2 * negative)" % RATIO_THRESHOLD_SCALE,
                  "bit = (d %s 0)" % q["comparator"],
                  "r = zero * %d + (1 - zero) * bit" % THRESHOLD_UNDEFINED]
    else:
        lines += ["sfix.set_precision(%d, %d)" % (FIXED_SCALE_BITS, FIXED_TOTAL_BITS),
                  "den = sum(b)",
                  "zero = (den == 0)",
                  "q = (sfix(sum(a)) / sfix(den)).v",
                  "r = zero * %d + (1 - zero) * q" % RATIO_UNDEFINED]
    if threshold and op != "RATIO":
        lines.append("r = (r %s limit)" % q["comparator"])
    # Sonuç yalnızca bütün kontroller geçerse açılır: önce eşik, sonra (Shamir'de) girdi taahhütleri
    output = ["print_ln('%s%%s', (r + mask).reveal())" % RESULT_TAG]
    if q["inputCheck"]:
        lines += input_check_source(n, q)
        output = gated("total_bad == 0", output, ["print_ln('%s' + ' %%s' * %d, *bad)" % (INPUT_REJECTED_TAG, n)])
    if threshold:
        output = gated("total_limit_bad == 0", output, ["print_ln('%s' + ' %%s' * %d, *limit_bad)" % (LIMIT_REJECTED_TAG, n)])
    return "\n".join(lines + output) + "\n"


def gated(condition, then_lines, else_lines):
    """Devrede açık (cint) bir koşula bağlı iki dal; iç içe kullanılabilir."""
    return (["@if_e(%s)" % condition, "def _():"] + ["    " + line for line in then_lines]
            + ["@else_", "def _():"] + ["    " + line for line in else_lines])


def comparison_bits(q, n):
    """Alanda karşılaştırmanın bit genişliği (-F): karşılaştırılan farkın en büyük mutlak değeri, işaret biti ile sığmalı.
    Karşılaştırma değeri |c| < compare_bound. Halkada karşılaştırma halkanın tamamıyla yapılır, bu değer kullanılmaz."""
    if q["output"] != "THRESHOLD":
        return 64
    bound, limit = INPUT_BOUNDS[q["operation"]], max(2 ** 62, compare_bound(q["operation"], n))
    if q["operation"] == "SUM":
        largest = n * bound + limit
    elif q["operation"] == "PRODUCT":
        largest = bound ** n + limit
    else:
        largest = n * bound * RATIO_THRESHOLD_SCALE + limit * n * bound
    bits = largest.bit_length() + 1
    if bits + 40 >= BN254_PRIME.bit_length() - 1:
        raise ValueError("Bu sorgu %d kurumla karşılaştırma alanına sığmıyor." % n)
    return bits


def ensure_masked_compiled(n, protocol, q, timeout=COMPILE_TIMEOUT):
    ring = is_ring_protocol(protocol)
    if q["inputCheck"] and ring:
        raise ValueError("Girdi kontrolü halka protokolünde yapılamaz.")
    if q["operation"] == "PRODUCT" and n > MAX_PRODUCT_PARTIES:
        raise ValueError("Çarpım en fazla %d kurumla yapılabilir." % MAX_PRODUCT_PARTIES)
    check_compare_value(q, n)
    source = masked_circuit_source(n, ring, q)
    if ring:
        field_args = ["-R", str(ring_bits(q))]
    else:
        # Asal derlemeye verilmez, taraflara çalışırken -P ile verilir. Derleyici asalı bilirse ona özel kod üretir;
        # BN254 gibi ikinin kuvvetinden uzak bir asalda bu kod bölme ve karşılaştırmayı onlarca kat pahalılaştırır.
        # Asalsız derlemede istatistiksel maskeli genel kod çıkar: her iki alanda da (-F bit + 40 bit) < asal olduğundan doğrudur.
        field_args = ["-F", str(comparison_bits(q, n))]
    # Derleme ayarları da ada girer: ayar değişince önbellekteki eski devre kullanılmaz
    name = "verimarket_%s_%s" % ("r" if ring else "f", hashlib.sha256((source + "|" + " ".join(field_args)).encode()).hexdigest()[:16])
    src = os.path.join(MPSPDZ_HOME, "Programs", "Source", name + ".mpc")
    with COMPILE_LOCK:
        if os.path.isfile(os.path.join(MPSPDZ_HOME, "Programs", "Schedules", name + ".sch")):
            return name
        with open(src, "w") as fh:
            fh.write(source)
        p = subprocess.run([sys.executable, os.path.join(MPSPDZ_HOME, "compile.py")] + field_args + [name],
                           cwd=MPSPDZ_HOME, capture_output=True, text=True, timeout=min(COMPILE_TIMEOUT, timeout))
    if p.returncode != 0:
        raise RuntimeError("Devre derlenemedi: " + (p.stderr or p.stdout)[-800:])
    return name


def check_input_bound(q, *values):
    bound = INPUT_BOUNDS[q["operation"]]
    if any(abs(v) >= bound for v in values):
        raise ValueError("Kurum değeri bu işlem için izin verilen aralığın dışında.")


def big_limbs(v):
    if not 0 <= v < BN254_PRIME:
        raise ValueError("Tuz veya taahhüt alanın dışında.")
    return [(v >> (MASK_LIMB_BITS * k)) & (2 ** MASK_LIMB_BITS - 1) for k in reversed(range(BIG_LIMBS))]


def run_masked_party(binary, protocol, data, pid, n, corrupt, value, denominator, mask, q, hosts, certs, base_port,
                     salts=(), commitments=(), deadline=None):
    ring = is_ring_protocol(protocol)
    job_dir = os.path.dirname(data)
    job_id = os.path.basename(job_dir)
    if is_aborted(job_id):
        raise JobAborted("İş iptal edildi; sonuç üretilmedi.")
    timeout = PARTY_TIMEOUT if deadline is None else min(PARTY_TIMEOUT, seconds_left(deadline))
    name = ensure_masked_compiled(n, protocol, q, timeout)
    for i, pem in certs.items():
        if i != pid:
            with open(os.path.join(data, "P%d.pem" % i), "w") as fh:
                fh.write(pem)
    subprocess.run(["openssl", "rehash", data], check=True, capture_output=True, timeout=30)
    limbs = []
    rest = mask
    for _ in range(MASK_LIMBS[ring]):
        limbs.insert(0, rest & (2 ** MASK_LIMB_BITS - 1))
        rest >>= MASK_LIMB_BITS
    if rest != 0 or mask < 0:
        raise ValueError("Maske beklenen aralıkta değil.")
    inputs = [value] + ([denominator] if q["operation"] == "RATIO" else [])
    if q["output"] == "THRESHOLD":
        inputs += limit_limbs(q["compareValue"])
    inputs += limbs
    if q["inputCheck"]:
        cols = 2 if q["operation"] == "RATIO" else 1
        if len(salts) != cols or len(commitments) != n or any(len(c) != cols for c in commitments):
            raise ValueError("Girdi kontrolü için tuz ve taahhüt listesi eksik.")
        for salt in salts:
            inputs += big_limbs(salt)
        for party in commitments:
            for c in party:
                inputs += big_limbs(c)
    input_prefix = os.path.join(job_dir, "Input")
    with open("%s-P%d-0" % (input_prefix, pid), "w") as fh:
        fh.write("".join("%d\n" % v for v in inputs))
    hosts_file = os.path.join(job_dir, "hosts")
    with open(hosts_file, "w") as fh:
        fh.write("\n".join(hosts) + "\n")
    cmd = [binary, "-N", str(n), "-p", str(pid), "-pn", str(base_port), "-IF", input_prefix, "--ip-file-name", hosts_file, "-OF", "."]
    if ring:
        cmd += ["-R", str(ring_bits(q))]
    else:
        cmd += ["-T", str(corrupt), "-P", str(field_prime(q))]
    # Süreç iptal edilebilir: kayıtlıyken gelen iptal onu öldürür; kayıttan hemen önce gelen iptal burada yakalanır
    proc = subprocess.Popen(cmd + [name], cwd=job_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    with JOBS_LOCK:
        RUNNING[job_id] = proc
        if job_id in ABORTED:
            proc.kill()
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise JobAborted("Taraf %d süre sınırında bitmedi; sonuç üretilmedi." % pid)
    finally:
        with JOBS_LOCK:
            RUNNING.pop(job_id, None)
    if is_aborted(job_id):
        raise JobAborted("İş iptal edildi; sonuç üretilmedi.")
    if proc.returncode != 0:
        raise RuntimeError("party %d hata: %s" % (pid, (stderr or stdout)[-600:]))
    return parse_result(stdout + "\n" + stderr)

class MpSpdzHandler(http.server.BaseHTTPRequestHandler):

    def do_GET(self):
        if urlparse(self.path).path in ("/health", "/"):
            self._json(200, {"status": "UP", "engine": "MP-SPDZ",
                             "binariesAvailable": {k: find_binary(k) is not None for k in PROTO_BIN}})
        else:
            self._json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        content_len = int(self.headers.get('Content-Length', 0))
        try:
            body = json.loads(self.rfile.read(content_len).decode('utf-8')) if content_len > 0 else {}
        except ValueError:
            return self._json(400, {"error": "Geçersiz JSON"})
        if path == "/api/v1/mpc/party-prepare":
            self.handle_party_prepare(body)
        elif path == "/api/v1/mpc/party-run":
            self.handle_party_run(body)
        elif path == "/api/v1/mpc/party-abort":
            self.handle_party_abort(body)
        else:
            self._json(404, {"error": "Endpoint not found"})

    def handle_party_prepare(self, body):
        """Adım 1: bu kurumun iş anahtarını üretir ve devreyi derler. Yalnızca sertifika dışarı çıkar."""
        protocol = body.get("protocol")
        if find_binary(protocol) is None:
            return self._json(501, {"success": False, "error": "MP-SPDZ ikilileri bulunamadı."})
        try:
            pid, n = int(body["partyId"]), int(body["numParties"])
            if not 0 <= pid < n:
                raise ValueError("partyId aralık dışında")
            job_id, deadline = body["jobId"], int(body["deadline"])
            if is_aborted(job_id):
                raise JobAborted("İş iptal edildi; sonuç üretilmedi.")
            left = seconds_left(deadline)
            data = job_data_dir(job_id, deadline)
            cert = prepare_job_cert(data, pid)
            ensure_masked_compiled(n, protocol, parse_query(body), left)
            # Derleme sürerken iptal gelmiş olabilir: anahtarlar bırakılmaz
            if is_aborted(job_id):
                shutil.rmtree(os.path.dirname(data), ignore_errors=True)
                raise JobAborted("İş iptal edildi; sonuç üretilmedi.")
            self._json(200, {"success": True, "partyId": pid, "certPem": cert})
        except JobAborted as e:
            self._json(409, {"success": False, "code": "ABORTED", "error": str(e)})
        except (KeyError, ValueError) as e:
            self._json(400, {"success": False, "error": "Geçersiz istek: %s" % e})
        except Exception as e:
            self._json(500, {"success": False, "error": str(e)})

    def handle_party_run(self, body):
        """Adım 2: SADECE bu tarafı çalıştırır. Girdi ve maske bu makineden çıkmaz.
        Açılan değer toplam + tüm maskelerdir; gerçek toplamı yalnızca maskeleri çözebilen tüketici bulur."""
        protocol = body.get("protocol")
        binary = find_binary(protocol)
        if binary is None:
            return self._json(501, {"success": False, "error": "MP-SPDZ ikilileri bulunamadı."})
        try:
            pid, n = int(body["partyId"]), int(body["numParties"])
            hosts = [str(h) for h in body["hosts"]]
            certs = {int(k): str(v) for k, v in body["certs"].items()}
            if len(hosts) != n or not 0 <= pid < n or sorted(certs) != list(range(n)):
                raise ValueError("hosts, certs ve partyId, numParties ile uyuşmalı")
            corrupt = 0 if is_ring_protocol(protocol) else corruption_bound(int(body["threshold"]), n)
            q = parse_query(body)
            value, mask = int(body["input"]), int(body["mask"])
            denominator = int(body.get("denominator", 0))
            check_input_bound(q, value, denominator)
            salts = [int(x) for x in body.get("salts", [])]
            commitments = [[int(x) for x in party] for party in body.get("commitments", [])]
            base_port = int(body["basePort"])
            deadline = int(body["deadline"])
            if is_aborted(body["jobId"]):
                raise JobAborted("İş iptal edildi; sonuç üretilmedi.")
            seconds_left(deadline)
            data = job_data_dir(body["jobId"])
            if not os.path.isfile(os.path.join(data, "P%d.key" % pid)):
                raise ValueError("Bu iş için party-prepare çağrılmamış")
        except JobAborted as e:
            return self._json(409, {"success": False, "code": "ABORTED", "error": str(e)})
        except (KeyError, ValueError) as e:
            return self._json(400, {"success": False, "error": "Geçersiz istek: %s" % e})
        except Exception as e:
            # Yanıtsız kapanan bağlantı koordinatörde nedeni belirsiz bir hataya dönüşürdü
            return self._json(500, {"success": False, "error": str(e)})
        try:
            out = run_masked_party(binary, protocol, data, pid, n, corrupt, value, denominator, mask, q, hosts, certs, base_port,
                                   salts, commitments, deadline)
            self._json(200, {"success": True, "partyId": pid, "maskedResult": None if out is None else str(out)})
        except JobAborted as e:
            self._json(409, {"success": False, "code": "ABORTED", "error": str(e)})
        except InputRejected as e:
            self._json(409, {"success": False, "code": "INPUT_REJECTED", "error": str(e)})
        except Exception as e:
            self._json(500, {"success": False, "error": str(e)})
        finally:
            shutil.rmtree(os.path.dirname(data), ignore_errors=True)

    def handle_party_abort(self, body):
        """İptal: işin süreci öldürülür, klasörü silinir. Yalnızca aynı makinedeki ajan çağırır (koordinatör imzasını o denetler)."""
        try:
            killed = abort_job(body["jobId"])
            self._json(200, {"success": True, "killed": killed})
        except (KeyError, ValueError) as e:
            self._json(400, {"success": False, "error": "Geçersiz istek: %s" % e})

    def _json(self, status, obj):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode('utf-8'))

def main():
    # Taraflar birbirini bekler; tek iş parçacıklı sunucu sağlık kontrolünü ve eşzamanlı işleri kilitlerdi.
    server = http.server.ThreadingHTTPServer((BIND_ADDRESS, PORT), MpSpdzHandler)
    print(f"[MP-SPDZ Engine] Ayrotek Veri Marketi MP-SPDZ Servisi Port {PORT}'de dinliyor...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[MP-SPDZ Engine] Kapatılıyor...")
        server.server_close()

if __name__ == '__main__':
    main()
