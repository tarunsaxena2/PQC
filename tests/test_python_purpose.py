"""Day 11: usage_purpose for Python, plus the comment/docstring/prose mask."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402
from purpose import PURPOSES, _BY_PATTERN, purpose_for, tag_purpose  # noqa: E402
from py_mask import PyMask  # noqa: E402

FIX = ROOT / "tests" / "lang_fixtures" / "python"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


def rows(findings):
    return sorted((f["line"], f["pattern_id"], f["primitive"], f["key_size"], f["usage_purpose"])
                  for f in findings)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_matches_expected(name):
    got = scanner.scan_path(str(FIX))
    got = [f for f in got if f["file"] == name]
    want = sorted((e["line"], e["pattern_id"], e["primitive"], e["key_size"], e["purpose"])
                  for e in EXPECTED[name])
    assert rows(got) == want


def test_nine_fixtures_and_a_clean_negative():
    assert len(EXPECTED) == 9
    assert EXPECTED["py_safe_negative.py"] == []


# ---- the table ---------------------------------------------------------------

def test_every_pattern_has_a_purpose_entry():
    missing = [p["id"] for p in scanner.ALL_PATTERNS if p["id"] not in _BY_PATTERN]
    assert missing == []


def test_table_uses_only_known_purposes():
    assert set(_BY_PATTERN.values()) <= set(PURPOSES)


@pytest.mark.parametrize("snippet,expected", [
    ("return pow(m, e, n)", "encrypt"),
    ("return pow(c, d, n)", "decrypt"),
    ("s = pow(digest, d, n)", "sign"),
    ("ok = pow(sig, e, n)", "verify"),
    ("x = pow(msg, public_exp, n)", "encrypt"),
    ("x = pow(ct, private_exp, n)", "decrypt"),
    ("x = pow(a, k, n)", "unknown"),
    ("x = (m ** e) % n", "encrypt"),
    ("x = (c ** d) % n", "decrypt"),
    ("nothing here", "unknown"),
])
def test_modular_exponentiation_purpose(snippet, expected):
    assert purpose_for("RSA-MODEXP", snippet) == expected
    assert purpose_for("RSA-MANUAL-MODPOW-OP", snippet) == expected


def test_signature_and_verification_keys():
    assert purpose_for("ECC-ECDSA", "sk = ecdsa.SigningKey.generate()") == "sign"
    assert purpose_for("ECC-ECDSA", "vk = ecdsa.VerifyingKey.from_string(b)") == "verify"
    assert purpose_for("ECC-EDDSA", "") == "sign"
    assert purpose_for("ECC-ECDH", "") == "key-agreement"


def test_unknown_stays_unknown_instead_of_being_guessed():
    for pid in ("RSA-IMPORT-PYCRYPTODOME", "AES-IMPORT", "ECC-IMPORT", "RSA-PUBLIC-EXP"):
        assert purpose_for(pid, "anything") == "unknown"
    assert purpose_for("NOT-A-PATTERN", "") == "unknown"


def test_tag_purpose_never_overrides_a_detector_that_already_knows():
    f = {"pattern_id": "RSA-GEN-PYCRYPTODOME", "usage_purpose": "sign", "snippet": ""}
    assert tag_purpose(f)["usage_purpose"] == "sign"
    g = {"pattern_id": "RSA-GEN-PYCRYPTODOME", "snippet": ""}
    assert tag_purpose(g)["usage_purpose"] == "keygen"


def test_all_languages_use_the_same_vocabulary():
    for sub in ("python", "java", "js"):
        for f in scanner.scan_path(str(ROOT / "tests" / "lang_fixtures" / sub)):
            assert f["usage_purpose"] in PURPOSES, (f["file"], f["usage_purpose"])


def test_demo_repo_purposes():
    got = {(f["file"], f["line"]): f["usage_purpose"] for f in scanner.scan_path(str(ROOT / "demo" / "sample_repo"))}
    assert got[("auth/keys.py", 12)] == "keygen"
    assert got[("auth/keys.py", 16)] == "hash"
    assert got[("service/TokenService.java", 17)] == "sign"
    assert got[("web/session.js", 11)] == "encrypt"


# ---- the mask ----------------------------------------------------------------

def find(code, ids=None):
    found = scanner.detect_regex("t.py", code, PyMask(code))
    return [f["pattern_id"] for f in found if ids is None or f["pattern_id"] in ids]


def test_comment_docstring_and_prose_string_are_hidden():
    code = ('# hashlib.md5 is weak\n'
            '"""We never use hashlib.sha1 here."""\n'
            'note = "do not call RSA.generate(1024) in this module please"\n')
    assert find(code) == []


def test_code_before_a_trailing_comment_is_kept():
    assert find("h = hashlib.md5(b'')  # weak hash\n") == ["HASH-WEAK"]


def test_comment_after_code_with_the_same_word_does_not_hide_code():
    assert "HASH-WEAK" in find("h = hashlib.md5(x)  # md5 again hashlib.md5\n")


def test_multiline_docstring_is_hidden_on_every_line():
    code = 'def f():\n    """\n    RSA.generate(1024)\n    hashlib.md5\n    """\n    return 1\n'
    assert find(code) == []


def test_algorithm_name_strings_are_kept():
    assert "AES-VARIANT" in find("alg = 'AES-256-GCM'\n")
    assert "HASH-HASHLIB-NEW" in find("h = hashlib.new('sha256')\n")


def test_commands_and_pem_in_sentence_like_strings_are_kept():
    assert "RSA-GEN-OPENSSL-CLI" in find('cmd = "openssl genrsa -aes256 2048"\n')
    assert "RSA-PEM-KEY" in find('k = "-----BEGIN RSA PRIVATE KEY----- MIIB ... and more words here"\n')


def test_python2_file_still_scans():
    code = 'print "hi"\nimport hashlib\nh = hashlib.md5(x)\n'
    assert "HASH-WEAK" in find(code)


def test_unterminated_string_does_not_crash_or_hide_the_rest():
    code = 'h = hashlib.md5(x)\nbad = "oops\n'
    assert "HASH-WEAK" in find(code)


def test_fstring_content_is_not_hidden():
    assert "HASH-WEAK" in find('msg = f"{hashlib.md5(x).hexdigest()} and some more words here"\n')


def test_empty_and_garbage_input():
    assert find("") == []
    assert find("\x00\x01 not python at all") is not None
