"""Week 2, Day 2: regression tests for the audit-based rule fixes (finding_filters.refine_python_findings).

Every fixed row of docs/python_fp_audit.md is replayed from its 11-line excerpt in data/labels/precision_python.csv:
it must fire today with the old rule (proof that it was a real false positive) and be dropped or relabelled with
ScanOptions(refine_python=True). The cases that must NOT change are pinned too, so a fix cannot hide real findings.
"""
import csv
import os
import re
import tempfile

import pytest

from src.finding_filters import library_rule_in_wrong_language, refine_python_findings
from src.scanner import ScanOptions, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ON = ScanOptions(refine_python=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _read(name):
    with open(os.path.join(ROOT, "data", "labels", name), encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _excerpt(context):
    lines, flagged = [], None
    for raw in context.split("\n"):
        m = re.match(r"^([> ])\s*\d+: ?(.*)$", raw)
        if m:
            lines.append(m.group(2))
            if m.group(1) == ">":
                flagged = len(lines)
    return lines, flagged


def _replay(context, opts, name="x.py"):
    lines, flagged = _excerpt(context)
    with tempfile.TemporaryDirectory() as d:
        write(os.path.join(d, name), "\n".join(lines) + "\n")
        return [(f["pattern_id"], f["primitive"]) for f in scan(d, opts).findings if f["line"] == flagged]


def scan_code(tmp_path, code, opts=ON, name="x.py"):
    write(str(tmp_path / name), code)
    return [(f["line"], f["pattern_id"], f["primitive"]) for f in scan(str(tmp_path), opts).findings]


# ---------- every audited row ----------

AUDIT = {a["audit_id"]: a for a in _read("audit_python_fp.csv")}
SHEET = {r["id"]: r for r in _read("precision_python.csv")}
FIXED = [a for a in AUDIT.values() if a["category"] in
         ("type-check", "wrong-primitive-pow", "wrong-primitive-wrapper", "wrong-primitive-modinv", "non-crypto-lookalike")]


# The audit suggested relabelling these two as ECC. They are elliptic-curve arithmetic inside a curve library
# (pow(x, 3, p) and a point-coordinate inverse), not a key being made or used, so they are dropped instead.
CURVE_MATHS = {"A08", "A14"}


def test_the_audit_has_the_expected_rows():
    assert len(AUDIT) == 20 and len(FIXED) == 14      # 4 import-only (Day 1) and 2 reference-only (kept) are not here


@pytest.mark.parametrize("audit_id", [a["audit_id"] for a in FIXED])
def test_audited_false_positive_is_fixed(audit_id):
    a = AUDIT[audit_id]
    context = SHEET[a["sample_id"]]["context"]
    name = SHEET[a["sample_id"]]["file"]               # the real path matters: kex_*.py, ecdsa/ellipticcurve.py
    before = _replay(context, None, name)
    assert a["rule_id"] in [r for r, _ in before], "was a real false positive, so it must fire without the fix"
    after = _replay(context, ON, name)
    assert a["rule_id"] not in [r for r, _ in after], audit_id          # never reported under the wrong rule again
    if a["fix_kind"] == "drop" or audit_id in CURVE_MATHS:
        assert after == [], audit_id
    else:                                           # relabel: still a finding, under the right primitive
        assert after, audit_id


def test_reference_only_hash_rows_are_kept_on_purpose():
    for audit_id in ("A19", "A20"):
        context = SHEET[AUDIT[audit_id]["sample_id"]]["context"]
        assert [r for r, _ in _replay(context, ON)] == [AUDIT[audit_id]["rule_id"]]


# ---------- what must NOT change (real findings stay) ----------

def test_real_textbook_rsa_decryption_is_kept(tmp_path):
    code = "def decrypt(c, d, n):\n    return pow(c, d, n)\n"
    assert (2, "RSA-MODEXP", "RSA") in scan_code(tmp_path, code)


def test_pow_in_a_key_exchange_file_becomes_dh(tmp_path):
    code = "def kex(self, f, x, P):\n    K = pow(f, x, P)  # diffie-hellman shared secret\n    return K\n"
    assert (2, "DH-MODEXP", "DH") in scan_code(tmp_path, code, name="kex_group14.py")


def test_pow_with_no_crypto_word_nearby_is_dropped(tmp_path):
    assert scan_code(tmp_path, "def f(base, m, mod):\n    return pow(base, m, mod)\n") == []


def test_public_exponent_in_a_key_call_is_kept(tmp_path):
    code = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    rules = [r for _, r, _ in scan_code(tmp_path, code)]
    assert "RSA-PUBLIC-EXP" in rules and "RSA-GEN-CRYPTOGRAPHY" in rules


def test_a_bare_65537_with_no_crypto_word_is_dropped(tmp_path):
    assert scan_code(tmp_path, "line = self.rfile.readline(65537)\n") == []


def test_a_real_ed25519_use_is_kept_but_its_isinstance_check_is_dropped(tmp_path):
    code = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
            "key = Ed25519PrivateKey.generate()\n"
            "ok = isinstance(key, Ed25519PrivateKey)\n")
    both = ScanOptions(refine_python=True, skip_python_imports=True)
    assert scan_code(tmp_path, code, both) == [(2, "ECC-EDDSA", "ECC")]      # import and isinstance line are gone


def test_libsodium_wrappers_are_relabelled_not_dropped(tmp_path):
    code = "pk, sk = lib.crypto_kx_keypair()\nvk, seed = lib.crypto_sign_seed_keypair(s)\nmy_keypair(1024)\n"
    got = scan_code(tmp_path, code)
    assert (1, "ECC-ECDH", "ECC") in got and (2, "ECC-EDDSA", "ECC") in got
    assert (3, "RSA-WRAPPER-CALL", "RSA") in got                              # an ordinary wrapper call still counts


def test_the_inverse_helper_definition_is_dropped_but_a_call_in_rsa_code_stays(tmp_path):
    code = "def inverse_mod(a, m):\n    return 1\n\nd = inverse_mod(e, phi)  # RSA private exponent\n"
    assert scan_code(tmp_path, code) == [(4, "RSA-MANUAL-INVFUNC", "RSA")]


def test_the_refinement_is_off_by_default_so_old_results_do_not_move(tmp_path):
    code = "line = self.rfile.readline(65537)\n"
    assert scan_code(tmp_path, code, opts=None) != []
    assert ScanOptions().refine_python is False


# ---------- comments, strings and docstrings (already ignored by src/py_mask.py; pinned here) ----------

def test_comments_docstrings_and_prose_strings_give_no_finding(tmp_path):
    code = ('"""Never call RSA.generate(1024) or hashlib.md5() here."""\n'
            "# key = RSA.generate(2048)\n"
            "msg = 'do not use hashlib.sha1() or pow(c, d, n) in new code'\n"
            "x = 1  # hashlib.md5(b'')\n")
    assert scan_code(tmp_path, code, opts=None) == []


# ---------- wrong language ----------

def test_python_library_rules_are_dropped_in_other_languages():
    assert library_rule_in_wrong_language({"pattern_id": "HASH-SHA2-HASHLIB"}, "src/Main.java")
    assert library_rule_in_wrong_language({"pattern_id": "RSA-GEN-PYCRYPTODOME"}, "a/b.go")
    assert not library_rule_in_wrong_language({"pattern_id": "HASH-SHA2-HASHLIB"}, "a/b.py")
    assert not library_rule_in_wrong_language({"pattern_id": "RSA-GEN-JAVA"}, "a/B.java")


def test_refine_ignores_out_of_range_line_numbers():
    f = {"pattern_id": "RSA-MODEXP", "line": 99, "primitive": "RSA"}
    assert refine_python_findings([f], "x = 1\n") == [f]


def test_pow_with_an_rsa_named_exponent_is_kept_even_with_no_other_word(tmp_path):
    assert scan_code(tmp_path, "def f(n, d, c):\n    return pow(c, d, n)\n") == [(2, "RSA-MODEXP", "RSA")]


# ---------- found by the second precision sample (docs/python_precision_v2.md) ----------

def test_a_prime_helper_definition_is_dropped_but_a_call_in_rsa_code_stays(tmp_path):
    code = "def getPrime(N, randfunc=None):\n    return 7\n\np = getPrime(1024)  # RSA prime\n"
    assert scan_code(tmp_path, code) == [(4, "RSA-MANUAL-PRIME", "RSA")]


@pytest.mark.parametrize("call", ["mldsa_keypair(level, pk, sk)", "ml_kem_keypair(pk, sk)", "kyber_keypair(pk, sk)"])
def test_a_post_quantum_keypair_call_is_not_reported_as_rsa(tmp_path, call):
    assert scan_code(tmp_path, "result = _raw_lib.%s\n" % call) == []
