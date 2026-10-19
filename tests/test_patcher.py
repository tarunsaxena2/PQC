"""Day 17: patch architecture + Python RSA encrypt/decrypt -> ML-KEM-768 + AES-256-GCM templates."""
import ast
import hashlib
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import patch_core as core  # noqa: E402
import patch_templates_py as T  # noqa: E402
import patcher  # noqa: E402
import scanner  # noqa: E402

pytest.importorskip("kyber_py")
pytest.importorskip("cryptography")


def finding(file, line, purpose, primitive="RSA", language="python"):
    return {"project": "p", "file": file, "line": line, "language": language, "primitive": primitive,
            "usage_purpose": purpose, "pattern_id": "x", "snippet": "", "confidence": "high",
            "key_size": None, "key_size_source": "unknown", "flags": []}


def patch_for(source, line, purpose, file="m.py"):
    return patcher.generate_patch(finding(file, line, purpose), textwrap.dedent(source).lstrip("\n"))


TEXTBOOK = """
    def encrypt(m, e, n):
        return pow(m, e, n)

    def decrypt(c, d, n):
        return (c ** d) % n
"""


# ---- registry ------------------------------------------------------------------------------
def test_registry_has_python_rsa_encrypt_and_decrypt_templates():
    keys = {(a, b, c) for a, b, c, _name in core.supported()}
    assert ("python", "RSA", "encrypt") in keys and ("python", "RSA", "decrypt") in keys
    names = {n for a, b, c, n in core.supported() if c == "encrypt"}
    assert {"textbook_encrypt", "pycryptodome_encrypt", "cryptography_encrypt"} <= names


# ---- one finding -> a diff ---------------------------------------------------------------------
def test_textbook_encrypt_patch():
    p = patch_for(TEXTBOOK, 2, "encrypt")
    assert p.status == "generated" and p.template == "textbook"
    assert p.before.strip() == "return pow(m, e, n)"
    assert p.after.strip() == "return kem_encrypt_int(e, m)"
    assert "-    return pow(m, e, n)" in p.diff and "+    return kem_encrypt_int(e, m)" in p.diff
    assert "+from pqc_hybrid import kem_encrypt, kem_encrypt_int" in p.diff
    assert "+++ b/pqc_hybrid.py" in p.diff                      # the helper file is part of the patch
    assert p.deps == ["kyber-py>=1.0", "cryptography>=42"]
    assert p.verified is False                                   # only the Day 19 harness sets this
    assert any("ciphertext format" in n for n in p.notes)
    assert ast.parse(p.new_source)


def test_textbook_decrypt_patch_handles_parenthesised_modexp():
    p = patch_for(TEXTBOOK, 5, "decrypt")
    assert p.status == "generated"
    assert p.after.strip() == "return kem_decrypt_int(d, c)"
    assert "from pqc_hybrid import kem_decrypt, kem_decrypt_int" in p.new_source


def test_pycryptodome_chained_call():
    src = """
        from Crypto.Cipher import PKCS1_OAEP
        def enc(key, data):
            return PKCS1_OAEP.new(key).encrypt(data)
        def dec(key, blob):
            return PKCS1_OAEP.new(key).decrypt(blob)
    """
    e, d = patch_for(src, 3, "encrypt"), patch_for(src, 5, "decrypt")
    assert e.after.strip() == "return kem_encrypt(key, data)" and e.template == "pycryptodome"
    assert d.after.strip() == "return kem_decrypt(key, blob)"


def test_cryptography_oaep_call():
    src = """
        from cryptography.hazmat.primitives.asymmetric import padding
        def enc(public_key, msg):
            return public_key.encrypt(msg, padding.OAEP(mgf=None, algorithm=None, label=None))
        def dec(private_key, blob):
            return private_key.decrypt(blob, padding.PKCS1v15())
    """
    e, d = patch_for(src, 3, "encrypt"), patch_for(src, 5, "decrypt")
    assert e.after.strip() == "return kem_encrypt(public_key, msg)" and e.template == "cryptography"
    assert d.after.strip() == "return kem_decrypt(private_key, blob)"


def test_import_goes_after_existing_imports_and_docstring():
    src = '"""doc"""\n\ndef f(m, e, n):\n    return pow(m, e, n)\n'
    p = patcher.generate_patch(finding("m.py", 4, "encrypt"), src)
    assert p.new_source.split("\n")[:3] == ['"""doc"""', "from pqc_hybrid import kem_encrypt, kem_encrypt_int", ""]
    again = core.apply_edits(p.new_source, [], p.imports)         # adding twice changes nothing
    assert again == p.new_source


# ---- unsupported cases never crash ------------------------------------------------------------------
@pytest.mark.parametrize("purpose", ["keygen", "hash", "unknown"])
def test_no_template_for_other_purposes(purpose):
    p = patch_for(TEXTBOOK, 2, purpose)
    assert p.status == "unsupported" and p.diff == "" and p.notes


def test_unrecognised_call_shape_is_unsupported():
    p = patch_for("def f(x):\n    return helper(x)\n", 2, "encrypt")
    assert p.status == "unsupported"


def test_multiline_call_is_unsupported_not_a_crash():
    src = "def f(m, e, n):\n    return pow(\n        m, e, n)\n"
    assert patcher.generate_patch(finding("m.py", 2, "encrypt"), src).status == "unsupported"


def test_syntax_error_file_and_bad_line_and_missing_source():
    assert patcher.generate_patch(finding("m.py", 1, "encrypt"), "def (:\n").status == "unsupported"
    assert patcher.generate_patch(finding("m.py", 99, "encrypt"), "x = 1\n").status == "unsupported"
    assert patcher.generate_patch(finding("m.py", 1, "encrypt"), None).status == "unsupported"


def test_other_languages_have_no_template_yet():
    f = finding("A.java", 3, "encrypt", language="java")
    assert patcher.generate_patch(f, "a\nb\nc\n").status == "unsupported"


def test_patch_is_json_serialisable():
    d = patch_for(TEXTBOOK, 2, "encrypt").to_dict()
    assert json.loads(json.dumps(d))["status"] == "generated"


# ---- the helper file really works -------------------------------------------------------------------
@pytest.fixture(scope="module")
def helper(tmp_path_factory):
    folder = tmp_path_factory.mktemp("helper")
    (folder / "pqc_hybrid.py").write_text(T.HELPER_SOURCE, encoding="utf-8")
    sys.path.insert(0, str(folder))
    try:
        import pqc_hybrid
        yield pqc_hybrid
    finally:
        sys.path.remove(str(folder))
        sys.modules.pop("pqc_hybrid", None)


def test_helper_round_trip_bytes_and_int(helper):
    ek, dk = helper.generate_keypair()
    assert len(ek) == 1184 and len(dk) == 2400
    for data in (b"", b"hi", b"x" * 5000):
        assert helper.kem_decrypt(dk, helper.kem_encrypt(ek, data)) == data
    for m in (0, 1, 255, 256, 12345678901234567890 ** 5):
        assert helper.kem_decrypt_int(dk, helper.kem_encrypt_int(ek, m)) == m


def test_helper_rejects_tampering_and_wrong_key(helper):
    from cryptography.exceptions import InvalidTag
    ek, dk = helper.generate_keypair()
    _ek2, dk2 = helper.generate_keypair()
    blob = bytearray(helper.kem_encrypt(ek, b"secret"))
    with pytest.raises(InvalidTag):
        helper.kem_decrypt(dk2, bytes(blob))
    for pos in (0, helper.KEM_CT_LEN + 2, len(blob) - 1):        # kem ct, nonce, tag
        bad = bytearray(blob)
        bad[pos] ^= 1
        with pytest.raises(InvalidTag):
            helper.kem_decrypt(dk, bytes(bad))
    with pytest.raises(ValueError):
        helper.kem_encrypt_int(ek, -1)


def test_ciphertexts_are_randomised(helper):
    ek, _dk = helper.generate_keypair()
    assert helper.kem_encrypt(ek, b"same") != helper.kem_encrypt(ek, b"same")


# ---- temp copy: patched code runs, original is untouched -----------------------------------------------
def tree_hash(folder):
    h = hashlib.sha256()
    for p in sorted(Path(folder).rglob("*")):
        if p.is_file():
            h.update(p.relative_to(folder).as_posix().encode() + p.read_bytes())
    return h.hexdigest()


def test_patched_copy_runs_and_original_is_untouched(tmp_path):
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / "sub" / "rsa_demo.py").write_text(textwrap.dedent(TEXTBOOK).lstrip("\n"), encoding="utf-8")
    before = tree_hash(proj)
    found = scanner.scan(str(proj)).findings
    wanted = [f for f in found if f["usage_purpose"] in ("encrypt", "decrypt")]
    assert {f["usage_purpose"] for f in wanted} == {"encrypt", "decrypt"}
    patches = patcher.generate_patches(wanted, str(proj))
    assert all(p.status == "generated" for p in patches)
    assert patcher.summarize(patches) == {"findings": 2, "generated": 2, "unsupported": 0, "verified": 0}

    with patcher.patched_copy(patches, str(proj)) as dest:
        assert tree_hash(proj) == before                          # original not changed while patched
        assert (Path(dest) / "sub" / "pqc_hybrid.py").is_file()
        code = ("import rsa_demo as m, pqc_hybrid as h\n"
                "ek, dk = h.generate_keypair()\n"
                "c = m.encrypt(123456789, ek, None)\n"
                "assert isinstance(c, bytes) and m.decrypt(c, dk, None) == 123456789\n"
                "print('ROUNDTRIP OK')\n")
        run = subprocess.run([sys.executable, "-c", code], cwd=Path(dest) / "sub", capture_output=True,
                             text=True, timeout=120)
        assert "ROUNDTRIP OK" in run.stdout, run.stderr
        patched_text = (Path(dest) / "sub" / "rsa_demo.py").read_text(encoding="utf-8")
        assert "pow(" not in patched_text and "** d" not in patched_text
    assert not Path(dest).exists()                                # temp copy removed
    assert tree_hash(proj) == before                              # original still identical


def test_cli_prints_a_diff_for_one_finding(tmp_path):
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "rsa_demo.py").write_text(textwrap.dedent(TEXTBOOK).lstrip("\n"), encoding="utf-8")
    fj = tmp_path / "findings.json"
    fj.write_text(json.dumps(scanner.scan(str(proj)).findings), encoding="utf-8")
    run = subprocess.run([sys.executable, str(ROOT / "src" / "patcher.py"), str(fj), "--root", str(proj),
                          "--only", "rsa_demo.py:2"], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    assert "+    return kem_encrypt_int(e, m)" in run.stdout and "NOTE:" in run.stdout


@pytest.mark.parametrize("line_src,expected", [
    ("    c = pow(m, e, n)", "    c = kem_encrypt_int(e, m)"),
    ("    return pow(int.from_bytes(msg, 'big'), pub[0], pub[1])", "    return kem_encrypt_int(pub[0], int.from_bytes(msg, 'big'))"),
    ("    out = [1, pow(m, e, n)]", "    out = [1, kem_encrypt_int(e, m)]"),
])
def test_textbook_call_inside_other_statements(line_src, expected):
    src = "def f(m, e, n, msg=b'', pub=(1, 2)):\n%s\n" % line_src
    p = patcher.generate_patch(finding("m.py", 2, "encrypt"), src)
    assert p.status == "generated" and p.after == expected


def test_cli_list_explains_why_a_row_is_unsupported(tmp_path):
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "rsa_demo.py").write_text("def encrypt(m, e, n):\n    return pow(m, e, n)\n", encoding="utf-8")
    other = finding("not_in_this_folder.py", 3, "encrypt")          # file lives in another project's folder
    here = finding("rsa_demo.py", 2, "encrypt")
    fj = tmp_path / "f.json"
    fj.write_text(json.dumps([here, other]), encoding="utf-8")
    run = subprocess.run([sys.executable, str(ROOT / "src" / "patcher.py"), str(fj), "--root", str(proj), "--list"],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    assert "generated" in run.stdout and "<- Source file not found under the scan folder" in run.stdout


# ---- files in sub-folders: the scanner records the project-relative name -----------------------------------
SRC = "def encrypt(m, e, n):\n    return pow(m, e, n)\n"


def test_source_in_a_subfolder_is_found_and_the_helper_goes_next_to_it(tmp_path):
    proj = tmp_path / "proj"
    (proj / "sub" / "pkg").mkdir(parents=True)
    (proj / "sub" / "pkg" / "rsa_demo.py").write_text(SRC, encoding="utf-8")
    (proj / "node_modules").mkdir()
    (proj / "node_modules" / "rsa_demo.py").write_text("junk\n", encoding="utf-8")      # must be ignored
    p, = patcher.generate_patches([finding("rsa_demo.py", 2, "encrypt")], str(proj))
    assert p.status == "generated" and p.file == "sub/pkg/rsa_demo.py"
    assert list(p.added_files) == ["sub/pkg/pqc_hybrid.py"]
    with patcher.patched_copy([p], str(proj)) as dest:
        assert (Path(dest) / "sub" / "pkg" / "pqc_hybrid.py").is_file()
        assert "kem_encrypt_int(e, m)" in (Path(dest) / "sub" / "pkg" / "rsa_demo.py").read_text(encoding="utf-8")


def test_obvious_location_wins_over_a_search(tmp_path):
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / "rsa_demo.py").write_text(SRC, encoding="utf-8")
    (proj / "sub" / "rsa_demo.py").write_text(SRC, encoding="utf-8")
    p, = patcher.generate_patches([finding("rsa_demo.py", 2, "encrypt")], str(proj))
    assert p.status == "generated" and p.file == "rsa_demo.py"


def test_two_files_with_the_same_name_are_refused_not_guessed(tmp_path):
    proj = tmp_path / "proj"
    for d in ("a", "b"):
        (proj / d).mkdir(parents=True)
        (proj / d / "rsa_demo.py").write_text(SRC, encoding="utf-8")
    p, = patcher.generate_patches([finding("rsa_demo.py", 2, "encrypt")], str(proj))
    assert p.status == "unsupported" and "More than one file named rsa_demo.py" in p.notes[0]


def test_path_with_a_folder_part_matches_only_that_folder(tmp_path):
    proj = tmp_path / "proj"
    for d in ("a", "b"):
        (proj / d).mkdir(parents=True)
        (proj / d / "rsa_demo.py").write_text(SRC, encoding="utf-8")
    p, = patcher.generate_patches([finding("b/rsa_demo.py", 2, "encrypt")], str(proj))
    assert p.status == "generated" and p.file == "b/rsa_demo.py"
