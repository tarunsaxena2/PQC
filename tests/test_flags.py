"""Day 12: edge-case flags in Python, Java and JavaScript."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import cbom as cbom_mod  # noqa: E402
import quantum_mapper as qm  # noqa: E402
import scanner  # noqa: E402
from flags import (FLAGS, PADDING_FLAGS, add_flag, apply_basic_flags, pattern_flags,  # noqa: E402
                   python_hardcoded_flags, size_flags)
from java_detector import detect_java, is_java_literal_bytes, split_args  # noqa: E402
from js_detector import detect_js  # noqa: E402

LANG = ROOT / "tests" / "lang_fixtures"


def expected(lang):
    return json.loads((LANG / lang / "expected.json").read_text(encoding="utf-8"))


# ---- whole fixtures, flags included ---------------------------------------------

@pytest.mark.parametrize("lang", ["java", "js"])
def test_java_and_js_fixture_flags_are_exact(lang):
    got = {}
    for f in scanner.scan(str(LANG / lang)).findings:
        got.setdefault(f["file"], []).append(f)
    for name, entries in expected(lang).items():
        want = sorted((e["line"], e["primitive"], tuple(sorted(e["flags"]))) for e in entries)
        have = sorted((f["line"], f["primitive"], tuple(f["flags"])) for f in got.get(name, []))
        assert have == want, name


def test_python_fixture_flags_are_exact():
    got = {}
    for f in scanner.scan(str(LANG / "python")).findings:
        got.setdefault(f["file"], []).append(f)
    for name, entries in expected("python").items():
        want = sorted((e["line"], e["pattern_id"], tuple(e["flags"])) for e in entries)
        have = sorted((f["line"], f["pattern_id"], tuple(f["flags"])) for f in got.get(name, []))
        assert have == want, name


@pytest.mark.parametrize("lang,name", [("java", "SafeNoCrypto.java"), ("js", "safe_negative.js"),
                                       ("python", "py_safe_negative.py")])
def test_negative_fixtures_have_zero_false_positives(lang, name):
    """Lookalike words (NoPadding, ECB, md5, zero buffers, 1024) must not be reported."""
    assert [f for f in scanner.scan(str(LANG / lang)).findings if f["file"] == name] == []


def test_every_flag_used_anywhere_is_in_the_vocabulary():
    for lang in ("java", "js", "python"):
        for f in scanner.scan(str(LANG / lang)).findings:
            assert set(f["flags"]) <= set(FLAGS), f
            assert f["flags"] == sorted(f["flags"])


# ---- unit: size and pattern flags -----------------------------------------------

@pytest.mark.parametrize("prim,kw,flagged", [
    ("RSA", {"modulus_bits": 1024}, True), ("RSA", {"modulus_bits": 2047}, True),
    ("RSA", {"modulus_bits": 2048}, False), ("RSA", {"modulus_bits": None}, False),
    ("DH", {"modulus_bits": 1024}, True), ("DSA", {"key_size": 1024}, True),
    ("ECC", {"key_size": 192}, True), ("ECC", {"key_size": 224}, False),
    ("ECC", {"key_size": 256}, False), ("AES", {"key_size": 128}, False),
    ("SHA", {"key_size": 160}, False),
])
def test_small_key_thresholds(prim, kw, flagged):
    f = {"primitive": prim, **kw}
    assert ("SMALL_KEY" in size_flags(f).get("flags", [])) is flagged


def test_add_flag_is_sorted_and_has_no_duplicates():
    f = {}
    for name in ("WEAK_HASH", "ECB", "WEAK_HASH"):
        add_flag(f, name)
    assert f["flags"] == ["ECB", "WEAK_HASH"]
    apply_basic_flags([f])
    assert f["flags"] == ["ECB", "WEAK_HASH"]                # idempotent


def test_pattern_flags_for_hash_and_ecb():
    assert pattern_flags({"pattern_id": "HASH-WEAK", "primitive": "SHA"})["flags"] == ["WEAK_HASH"]
    assert pattern_flags({"pattern_id": "AES-NEW", "primitive": "AES",
                          "snippet": "AES.new(k, AES.MODE_ECB)"})["flags"] == ["ECB"]
    assert "flags" not in pattern_flags({"pattern_id": "AES-NEW", "primitive": "AES",
                                         "snippet": "AES.new(k, AES.MODE_GCM)"})
    assert "flags" not in pattern_flags({"pattern_id": "HASH-SHA2-HASHLIB", "primitive": "SHA", "snippet": ""})


# ---- Python: hard-coded key / IV -------------------------------------------------

def py_flags(code):
    findings = [{"pattern_id": pid, "line": i + 1, "primitive": "AES", "snippet": ln}
                for i, ln in enumerate(code.splitlines())
                for pid in ("AES-NEW", "AES-FERNET", "AES-CRYPTOGRAPHY") if _hit(pid, ln)]
    python_hardcoded_flags(code, findings)
    return {f["line"]: f.get("flags", []) for f in findings}


def _hit(pid, line):
    return {"AES-NEW": "AES.new(", "AES-FERNET": "Fernet(", "AES-CRYPTOGRAPHY": "AESGCM("}[pid] in line


@pytest.mark.parametrize("call,flags", [
    ('AES.new(b"0123456789abcdef", AES.MODE_CBC, iv=b"1111111111111111")', ["HARDCODED_IV", "HARDCODED_KEY"]),
    ('AES.new(b"0123456789abcdef", AES.MODE_CBC, b"1111111111111111")', ["HARDCODED_IV", "HARDCODED_KEY"]),
    ('AES.new(b"ab" * 8, AES.MODE_GCM, nonce=b"123456789012")', ["HARDCODED_IV", "HARDCODED_KEY"]),
    ('AES.new(bytes.fromhex("00112233445566778899aabbccddeeff"), AES.MODE_GCM)', ["HARDCODED_KEY"]),
    ('AES.new(base64.b64decode("MDEyMzQ1Njc4OWFiY2RlZg=="), AES.MODE_GCM)', ["HARDCODED_KEY"]),
    ('AES.new(key, AES.MODE_CBC, iv=iv)', []),
    ('AES.new(get_key(), AES.MODE_CBC, iv=os.urandom(16))', []),
    ('AES.new(os.urandom(16), AES.MODE_ECB)', []),
    ('AES.new(key=b"0123456789abcdef", mode=AES.MODE_GCM)', ["HARDCODED_KEY"]),
    ('Fernet(b"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")', ["HARDCODED_KEY"]),
    ('Fernet(Fernet.generate_key())', []),
    ('AESGCM(b"0123456789abcdef0123456789abcdef")', ["HARDCODED_KEY"]),
])
def test_python_hardcoded_calls(call, flags):
    assert py_flags(call + "\n")[1] == flags


def test_python_constants_and_scoping():
    code = ('KEY = b"0123456789abcdef"\n'
            'def a():\n    return AES.new(KEY, AES.MODE_GCM)\n'                    # line 3: module literal
            'def b(KEY):\n    return AES.new(KEY, AES.MODE_GCM)\n'                # line 5: parameter shadows
            'def c():\n    KEY = open("k", "rb").read()\n    return AES.new(KEY, AES.MODE_GCM)\n'   # 8: local, not literal
            'def d():\n    k = b"0123456789abcdef"\n    return AES.new(k, AES.MODE_GCM)\n')        # 11: local literal
    got = py_flags(code)
    assert got[3] == ["HARDCODED_KEY"] and got[5] == [] and got[8] == [] and got[11] == ["HARDCODED_KEY"]


def test_python_module_constant_that_is_reassigned_is_not_trusted():
    code = 'KEY = b"0123456789abcdef"\nKEY = load_key()\nAES.new(KEY, AES.MODE_GCM)\n'
    assert py_flags(code)[3] == []


def test_python_hardcoded_check_survives_python2_code():
    assert python_hardcoded_flags('print "x"\nAES.new("k")\n', [{"pattern_id": "AES-NEW", "line": 2}])


# ---- Java ----------------------------------------------------------------------

@pytest.mark.parametrize("arg,expected_literal", [
    ('"0123456789abcdef".getBytes()', True),
    ('"0123456789abcdef".getBytes(StandardCharsets.UTF_8)', True),
    ('new byte[] {1, 2, 3}', True),
    ('new byte[16]', True),
    ('java.util.Base64.getDecoder().decode("QUJD")', True),
    ('Base64.getDecoder().decode("QUJD")', True),
    ('DatatypeConverter.parseHexBinary("00ff")', True),
    ('Hex.decodeHex("00ff")', True),
    ('key.getBytes()', False),
    ('new byte[n]', False),
    ('raw', False),
    ('Base64.getDecoder().decode(encoded)', False),
    ('System.getenv("KEY").getBytes()', False),
])
def test_java_literal_bytes(arg, expected_literal):
    assert is_java_literal_bytes(arg) is expected_literal


def test_split_args_respects_nesting():
    assert split_args('new byte[] {1, 2}, "AES"') == ['new byte[] {1, 2}', '"AES"']
    assert split_args('f(a, b), c') == ['f(a, b)', 'c']
    assert split_args('') == []


def test_java_iv_and_nonce_only_when_literal():
    code = ('class T { void m(byte[] iv) {\n'
            ' new IvParameterSpec(iv);\n'
            ' new IvParameterSpec(new byte[16]);\n'
            ' new GCMParameterSpec(128, iv);\n'
            ' new GCMParameterSpec(128, "123456789012".getBytes());\n}}\n')
    got = [(f["line"], f["flags"]) for f in detect_java("T.java", code)]
    assert got == [(3, ["HARDCODED_IV"]), (5, ["HARDCODED_IV"])]


def test_java_small_and_large_keys():
    code = ('class T { void m() throws Exception {\n'
            ' KeyPairGenerator a = KeyPairGenerator.getInstance("RSA");\n a.initialize(1024);\n'
            ' KeyPairGenerator b = KeyPairGenerator.getInstance("EC");\n b.initialize(new ECGenParameterSpec("secp192r1"));\n'
            ' KeyPairGenerator c = KeyPairGenerator.getInstance("RSA");\n c.initialize(4096);\n}}\n')
    assert [f["flags"] for f in detect_java("T.java", code)] == [["SMALL_KEY"], ["SMALL_KEY"], []]


# ---- JavaScript ----------------------------------------------------------------

def js_flags(args):
    f = detect_js("t.js", "const c = crypto.createCipheriv(%s);\n" % args)
    return f[0]["flags"] if f else None


@pytest.mark.parametrize("args,flags", [
    ("'aes-256-cbc', 'k'.repeat(32), 'i'.repeat(16)", []),                   # computed: not a plain literal
    ("'aes-256-cbc', 'abcdefghijklmnopqrstuvwxyz012345', 'abcdefghijklmnop'", ["HARDCODED_IV", "HARDCODED_KEY"]),
    ("'aes-128-cbc', Buffer.from('0123456789abcdef'), Buffer.alloc(16)", ["HARDCODED_IV", "HARDCODED_KEY"]),
    ("'aes-128-cbc', Buffer.from('00112233', 'hex'), Buffer.from([1, 2, 3])", ["HARDCODED_IV", "HARDCODED_KEY"]),
    ("'aes-256-cbc', `0123456789abcdef`, iv", ["HARDCODED_KEY"]),
    ("'aes-256-cbc', `${secret}`, iv", []),
    ("'aes-256-cbc', Buffer.from(process.env.KEY, 'hex'), iv", []),
    ("'aes-256-gcm', key, crypto.randomBytes(12)", []),
    ("'aes-128-ecb', key, null", ["ECB"]),
    ("'aes-256-cbc', key, new Uint8Array(16)", ["HARDCODED_IV"]),
])
def test_js_hardcoded_arguments(args, flags):
    assert js_flags(args) == flags


def test_js_const_literal_and_parameter_shadowing():
    code = ("const KEY = 'abcdefghijklmnopqrstuvwxyz012345';\n"
            "crypto.createCipheriv('aes-256-cbc', KEY, iv);\n"
            "function f(KEY) { return crypto.createCipheriv('aes-256-cbc', KEY, iv); }\n")
    got = {f["line"]: f["flags"] for f in detect_js("t.js", code)}
    assert got[2] == ["HARDCODED_KEY"] and got[3] == []


def test_js_small_rsa_key_flag():
    code = "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\ncrypto.generateKeyPairSync('rsa', { modulusLength: 3072 });\n"
    assert [f["flags"] for f in detect_js("t.js", code)] == [["SMALL_KEY"], []]


# ---- CBOM: only padding flags are a padding risk -----------------------------------

def cbom_padding(flags):
    f = {"file": "a.py", "line": 1, "primitive": "RSA", "pattern_id": "RSA-GEN-PYCRYPTODOME",
         "key_size": 2048, "modulus_bits": 2048, "confidence": "high", "project": "p",
         "flags": flags}
    doc = cbom_mod.build_cbom([qm.map_finding(f)], None)
    return doc["entries"][0]["padding_risk"]


def test_non_padding_flags_are_not_a_padding_risk():
    for flags in ([], ["SMALL_KEY"], ["HARDCODED_KEY"], ["WEAK_HASH", "SMALL_KEY"]):
        assert cbom_padding(flags)["status"] == "unknown", flags


def test_padding_flags_still_flag_the_entry():
    r = cbom_padding(["SMALL_KEY", "NO_PADDING"])
    assert r["status"] == "flagged" and "NO_PADDING" in r["weakness"] and "SMALL_KEY" not in r["weakness"]
    assert cbom_padding(["PKCS1_V15"])["status"] == "flagged"
    assert set(PADDING_FLAGS) == {"NO_PADDING", "PKCS1_V15"}
