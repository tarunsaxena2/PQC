"""Day 3: the AST detector finds aliased calls and never loses regex findings."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402
import ast_detector  # noqa: E402


def scan_text(tmp_path, code, name="m.py"):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return scanner.scan(str(tmp_path)).findings


def test_alias_import_is_detected(tmp_path):
    code = ("from Crypto.PublicKey import RSA as R\n"
            "key = R.generate(2048)\n")
    hits = [f for f in scan_text(tmp_path, code) if f["pattern_id"] == "RSA-GEN-PYCRYPTODOME"]
    assert len(hits) == 1
    assert hits[0]["line"] == 2 and hits[0]["key_size"] == 2048
    assert hits[0]["key_size_source"] == "literal"


def test_module_alias_and_keyword_size(tmp_path):
    code = ("import cryptography.hazmat.primitives.asymmetric.rsa as crsa\n"
            "k = crsa.generate_private_key(public_exponent=65537, key_size=4096)\n")
    hits = [f for f in scan_text(tmp_path, code) if f["pattern_id"] == "RSA-GEN-CRYPTOGRAPHY"]
    assert len(hits) == 1 and hits[0]["key_size"] == 4096


def test_from_import_function_alias(tmp_path):
    code = "from Crypto.PublicKey.RSA import generate as gen\nk = gen(bits=1024)\n"
    hits = [f for f in scan_text(tmp_path, code) if f["pattern_id"] == "RSA-GEN-PYCRYPTODOME"]
    assert len(hits) == 1 and hits[0]["key_size"] == 1024


def test_no_double_count_when_regex_already_matches(tmp_path):
    code = "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
    hits = [f for f in scan_text(tmp_path, code) if f["pattern_id"] == "RSA-GEN-PYCRYPTODOME"]
    assert len(hits) == 1


def test_unrelated_rsa_name_is_not_flagged(tmp_path):
    code = "class R:\n    def generate(self, n):\n        return n\nR().generate(2048)\n"
    assert not [f for f in scan_text(tmp_path, code) if f["primitive"] == "RSA"
                and f["pattern_id"].startswith("RSA-GEN")]


def test_python2_file_falls_back_to_regex(tmp_path):
    code = 'print "hi"\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n'
    assert ast_detector.detect_ast("m.py", code) is None
    hits = [f for f in scan_text(tmp_path, code) if f["pattern_id"] == "RSA-GEN-PYCRYPTODOME"]
    assert len(hits) == 1 and hits[0]["key_size"] == 2048


def test_ast_never_removes_regex_findings(tmp_path):
    code = ("import rsa\n"
            "from Crypto.PublicKey import RSA as R\n"
            "a = R.generate(3072)\n"
            "(pub, priv) = rsa.newkeys(512)\n")
    (tmp_path / "m.py").write_text(code, encoding="utf-8")
    text = code
    regex = scanner.detect_regex("m.py", text)
    both = scanner.detect_python("m.py", text)
    key = lambda f: (f["line"], f["pattern_id"])
    assert {key(f) for f in regex} <= {key(f) for f in both}
    assert len(both) > len(regex)           # the alias call was added


def test_contract_fields_present(tmp_path):
    from finding import REQUIRED_FIELDS
    code = "from Crypto.PublicKey import RSA as R\nk = R.generate(2048)\n"
    for f in scan_text(tmp_path, code):
        assert set(REQUIRED_FIELDS) <= set(f)
        assert f["project"] == tmp_path.name
