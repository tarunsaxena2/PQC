"""Day 9: the JavaScript/TypeScript detector matches fixtures and tricky source."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402
from js_detector import detect_js, mask_js  # noqa: E402
from java_detector import eval_int  # noqa: E402

FIX = ROOT / "tests" / "lang_fixtures" / "js"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_matches_expected(name):
    text = (FIX / name).read_text(encoding="utf-8")
    got = detect_js(name, text)
    want = EXPECTED[name]
    assert sorted((f["line"], f["primitive"], tuple(sorted(f["flags"])), f["key_size"]) for f in got) \
        == sorted((e["line"], e["primitive"], tuple(sorted(e["flags"])), e["key_size"]) for e in want)
    by_line = {e["line"]: e for e in want}
    for f in got:
        assert f["usage_purpose"] == by_line[f["line"]]["purpose"]


def test_scanner_routes_js_and_ts_files():
    res = scanner.scan(str(FIX))
    assert len(res.findings) == sum(len(v) for v in EXPECTED.values())
    assert {f["language"] for f in res.findings} == {"javascript", "typescript"}
    for f in res.findings:
        assert (f["key_size"] is None) == (f["key_size_source"] == "unknown")


def run(code):
    return detect_js("t.js", code)


def test_comments_strings_and_regex_literals_are_ignored():
    code = ("// crypto.createHash('md5')\n"
            "/* generateKeyPairSync('rsa') */\n"
            "const s = \"crypto.createHash('md5')\";\n"
            "const t = `generateKeyPairSync('rsa')`;\n"
            "const r = /createHash\\('md5'\\)/;\n")
    assert run(code) == []


def test_url_with_double_slash_inside_string_is_not_a_comment():
    code = "const u = 'http://x.test'; crypto.createHash('md5');\n"
    assert [f["pattern_id"] for f in run(code)] == ["JS-HASH-MD5"]


def test_multiline_options_object():
    code = ("const k = crypto.generateKeyPairSync(\n  'rsa',\n  {\n"
            "    modulusLength: 3072,\n    publicKeyEncoding: { type: 'spki' },\n  });\n")
    f = run(code)[0]
    assert (f["line"], f["key_size"], f["modulus_bits"], f["key_size_source"]) == (1, 3072, 3072, "literal")


def test_const_and_arithmetic_sizes():
    code = ("const BITS = 2 ** 11;\nconst HALF = BITS / 2;\n"
            "crypto.generateKeyPairSync('rsa', { modulusLength: BITS });\n"
            "crypto.generateKeyPairSync('dsa', { modulusLength: HALF });\n"
            "crypto.generateKeyPairSync('rsa', { modulusLength: 0x800 });\n")
    got = run(code)
    assert [f["key_size"] for f in got] == [2048, 1024, 2048]
    assert got[0]["key_size_source"] == "inferred"


def test_function_parameter_is_unknown_not_guessed():
    code = ("const bits = 2048;\n"
            "function make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }\n")
    f = run(code)[0]
    assert f["key_size"] is None and f["key_size_source"] == "unknown"
    code2 = "crypto.generateKeyPairSync('rsa', { modulusLength: userBits });\n"
    assert run(code2)[0]["key_size"] is None


def test_conflicting_constants_are_unknown():
    code = ("let n = 1024;\nn = 2048;\nconst n2 = 1;\nvar n = 4096;\n"
            "crypto.generateKeyPairSync('rsa', { modulusLength: n });\n")
    assert run(code)[0]["key_size"] is None


def test_implausible_sizes_rejected():
    for bad in ("7", "99999"):
        assert run("crypto.generateKeyPairSync('rsa', { modulusLength: %s });\n" % bad)[0]["key_size"] is None


def test_ec_curves_and_dh_groups():
    got = run("crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });\n"
              "crypto.getDiffieHellman('modp14');\n"
              "crypto.createECDH('secp521r1');\n")
    assert [(f["primitive"], f["key_size"]) for f in got] == [("ECC", 384), ("DH", 2048), ("ECC", 521)]


def test_rsa_padding_defaults():
    code = ("crypto.publicEncrypt(key, buf);\n"                                       # OAEP default
            "crypto.privateEncrypt(key, buf);\n"                                      # PKCS1 default
            "crypto.publicDecrypt({ key, padding: crypto.constants.RSA_NO_PADDING }, b);\n"
            "crypto.privateDecrypt({\n  key,\n  padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,\n}, b);\n")
    flags = {f["line"]: f["flags"] for f in run(code)}
    assert flags == {1: [], 2: ["PKCS1_V15"], 3: ["NO_PADDING"], 4: []}


def test_cipher_names():
    code = ("crypto.createCipheriv('aes-256-cbc', k, iv);\n"
            "crypto.createDecipheriv('AES-192-ECB', k, null);\n"
            "crypto.createCipheriv('chacha20-poly1305', k, iv);\n"
            "crypto.createCipheriv('aes128', k, iv);\n")
    got = run(code)
    assert [(f["line"], f["key_size"], f["flags"], f["usage_purpose"]) for f in got] == [
        (1, 256, [], "encrypt"), (2, 192, ["ECB"], "decrypt"), (4, 128, [], "encrypt")]


def test_sign_names_without_a_key_type_are_not_guessed():
    assert run("crypto.createSign('SHA256');\n") == []
    assert [f["primitive"] for f in run("crypto.createSign('ecdsa-with-SHA1');\n"
                                        "crypto.createVerify('DSA-SHA1');\n")] == ["ECC", "DSA"]


def test_jwt_algorithms():
    code = ("jwt.verify(t, k, { algorithms: ['RS256', 'ES384', 'HS256'] });\n"
            "const h = { alg: 'EdDSA' };\njwt.sign(p, k, { algorithm: 'HS256' });\n")
    got = run(code)
    assert sorted((f["line"], f["primitive"]) for f in got) == [(1, "ECC"), (1, "RSA"), (2, "ECC")]


def test_webcrypto_variants():
    code = ("crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);\n"
            "subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);\n"
            "subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);\n")
    got = run(code)
    assert [(f["primitive"], f["key_size"], f["usage_purpose"]) for f in got] == [
        ("AES", 256, "keygen"), ("ECC", 256, "key-agreement")]


def test_forge():
    code = ("const kp = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });\n"
            "const k2 = forge.pki.rsa.generateKeyPair(1024);\n"
            "const md = forge.md.sha1.create();\n"
            "const c = forge.cipher.createCipher('AES-ECB', key);\n")
    got = run(code)
    assert [f["key_size"] for f in got[:2]] == [2048, 1024]
    assert got[2]["flags"] == ["WEAK_HASH"] and got[3]["flags"] == ["ECB"]


def test_math_random_is_low_confidence_and_randombytes_is_safe():
    got = run("const a = Math.random();\nconst b = crypto.randomBytes(8);\n")
    assert len(got) == 1 and got[0]["confidence"] == "low" and got[0]["flags"] == ["INSECURE_RNG"]


def test_typescript_and_module_extensions_are_scanned(tmp_path):
    for name in ("a.ts", "b.mjs", "c.cjs", "d.jsx", "e.tsx"):
        (tmp_path / name).write_text("const h = crypto.createHash('sha1');\n")
    res = scanner.scan(str(tmp_path))
    assert res.files_scanned == 5 and len(res.findings) == 5
    assert {f["language"] for f in res.findings} == {"javascript", "typescript"}


def test_minified_bundle_is_skipped(tmp_path):
    (tmp_path / "app.js").write_text("var a=1;" * 400 + "crypto.createHash('md5');\n")
    (tmp_path / "vendor.min.js").write_text("crypto.createHash('md5');\n")
    res = scanner.scan(str(tmp_path))
    assert res.files_skipped == 2 and res.findings == []


def test_mask_keeps_offsets_and_garbage_does_not_crash():
    text = "a /* x */ b // y\n'str' `tpl`"
    code, spans = mask_js(text)
    assert len(code) == len(text) and code.count("\n") == 1 and len(spans) == 2
    assert run("'unterminated crypto.createHash('md5')") is not None
    assert run("/* never closed crypto.createHash('md5')") == []
    assert run("") == []


def test_shared_evaluator_still_handles_java_and_js_numbers():
    look = lambda n: (None, "unknown")
    assert eval_int("2 ** 10", look) == (1024, "inferred")
    assert eval_int("0x10001", look) == (65537, "literal")
    assert eval_int("2_048", look) == (2048, "literal")
    assert eval_int("1 << 11", look) == (2048, "inferred")
    assert eval_int("2 ** 99", look)[0] is None
