"""Day 7: the Java detector matches the fixtures and handles tricky source."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402
from java_detector import detect_java, parse_transformation  # noqa: E402

FIX = ROOT / "tests" / "lang_fixtures" / "java"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


def key(f):
    return (f["line"], f["primitive"], tuple(sorted(f["flags"])))


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_matches_expected(name):
    text = (FIX / name).read_text(encoding="utf-8")
    got = detect_java(name, text)
    want = EXPECTED[name]
    assert sorted(key(f) for f in got) == sorted(
        (e["line"], e["primitive"], tuple(sorted(e["flags"]))) for e in want)
    by_line = {e["line"]: e for e in want}
    for f in got:
        assert f["usage_purpose"] == by_line[f["line"]]["purpose"]
        assert f["key_size"] == by_line[f["line"]]["key_size"]       # Day 8: exact


def test_scanner_uses_the_java_detector_for_java_files():
    res = scanner.scan(str(FIX))
    assert len(res.findings) == sum(len(v) for v in EXPECTED.values())
    assert {f["language"] for f in res.findings} == {"java"}
    for f in res.findings:
        assert (f["key_size"] is None) == (f["key_size_source"] == "unknown")


def run(code):
    return detect_java("T.java", code)


def test_comments_and_strings_are_ignored():
    code = ('// Cipher.getInstance("RSA/ECB/NoPadding");\n'
            '/* KeyPairGenerator.getInstance("RSA"); */\n'
            'String s = "Cipher.getInstance(\\"RSA\\")";\n')
    assert run(code) == []


def test_real_call_after_a_comment_on_the_same_line():
    code = 'Cipher c = /* note */ Cipher.getInstance("RSA/ECB/NoPadding");\n'
    got = run(code)
    assert len(got) == 1 and got[0]["flags"] == ["NO_PADDING"]


def test_multiline_call_reports_the_line_of_the_api():
    code = ('Cipher c =\n'
            '    Cipher.getInstance(\n'
            '        "RSA/ECB/PKCS1Padding");\n')
    got = run(code)
    assert [(f["line"], f["flags"]) for f in got] == [(2, ["PKCS1_V15"])]


def test_provider_argument_and_whitespace():
    code = 'KeyPairGenerator g = KeyPairGenerator . getInstance ( "RSA" , "BC" );\n'
    assert [f["primitive"] for f in run(code)] == ["RSA"]


def test_plain_aes_defaults_to_ecb_in_java():
    got = run('Cipher c = Cipher.getInstance("AES");\n')
    assert got[0]["flags"] == ["ECB"]
    assert run('Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n')[0]["flags"] == []


def test_secure_random_is_not_reported_but_random_variants_are():
    code = ("SecureRandom a = new SecureRandom();\n"
            "Random b = new java.util.Random(42);\n"
            "double d = Math.random();\n"
            "int x = ThreadLocalRandom.current().nextInt();\n")
    assert [(f["line"], f["pattern_id"]) for f in run(code)] == [
        (2, "JAVA-RNG-RANDOM"), (3, "JAVA-RNG-MATH-RANDOM"), (4, "JAVA-RNG-THREADLOCAL")]


def test_dynamic_algorithm_name_is_not_guessed():
    assert run("Cipher c = Cipher.getInstance(algorithm);\n") == []
    assert run('Cipher c = Cipher.getInstance("ChaCha20-Poly1305");\n') == []


def test_secret_key_spec_and_digests():
    code = ('SecretKeySpec k = new SecretKeySpec(raw, "AES");\n'
            'MessageDigest m = MessageDigest.getInstance("SHA-512");\n'
            'MessageDigest w = MessageDigest.getInstance("MD2");\n')
    got = {f["line"]: f for f in run(code)}
    assert got[1]["usage_purpose"] == "key-material" and got[1]["confidence"] == "medium"
    assert got[2]["flags"] == [] and got[3]["flags"] == ["WEAK_HASH"]


def test_signature_variants():
    code = ('Signature.getInstance("SHA384withECDSA");\n'
            'Signature.getInstance("RSASSA-PSS");\n'
            'Signature.getInstance("SHA256withDSA");\n'
            'Signature.getInstance("Ed25519");\n')
    assert [f["primitive"] for f in run(code)] == ["ECC", "RSA", "DSA", "ECC"]


def test_parse_transformation():
    assert parse_transformation("rsa/ecb/NoPadding") == ("RSA", "ECB", "NOPADDING")
    assert parse_transformation("AES") == ("AES", None, None)


def test_garbage_input_does_not_crash():
    assert run('"unterminated string Cipher.getInstance("RSA")') is not None
    assert run("/* never closed Cipher.getInstance(\"RSA\")") == []
    assert run("") == []
