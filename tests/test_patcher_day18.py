"""Day 18: ML-DSA signatures, ML-KEM key agreement, AES-128 -> AES-256, SHA-1/MD5 -> SHA-256."""
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import patch_core as core  # noqa: E402
import patcher  # noqa: E402

pytest.importorskip("kyber_py")
pytest.importorskip("dilithium_py")
pytest.importorskip("cryptography")


def finding(line, primitive, purpose, file="m.py", flags=()):
    return {"project": "p", "file": file, "line": line, "language": "python", "primitive": primitive,
            "usage_purpose": purpose, "pattern_id": "x", "snippet": "", "confidence": "high",
            "key_size": None, "key_size_source": "unknown", "flags": list(flags)}


def patch(source, line, primitive, purpose, flags=()):
    return patcher.generate_patch(finding(line, primitive, purpose, flags=flags),
                                  textwrap.dedent(source).lstrip("\n"))


def run_patched(tmp_path, source, findings, code):
    """Patch a one-file project in a temp copy and run `code` there. Returns stdout."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "m.py").write_text(textwrap.dedent(source).lstrip("\n"), encoding="utf-8")
    patches = patcher.generate_patches(findings, str(proj))
    assert all(p.status == "generated" for p in patches), [p.notes for p in patches]
    with patcher.patched_copy(patches, str(proj)) as dest:
        run = subprocess.run([sys.executable, "-c", code], cwd=dest, capture_output=True, text=True, timeout=180)
    assert run.returncode == 0, run.stderr
    return run.stdout


def test_every_planned_primitive_has_a_python_template():
    keys = {(a, b, c) for a, b, c, _n in core.supported()}
    for needed in [("python", "RSA", "sign"), ("python", "ECC", "sign"), ("python", "DSA", "sign"),
                   ("python", "RSA", "verify"), ("python", "ECC", "verify"),
                   ("python", "ECC", "key-agreement"), ("python", "DH", "key-agreement"),
                   ("python", "AES", "encrypt"), ("python", "SHA", "hash")]:
        assert needed in keys


# ---- signatures -> ML-DSA-65 -----------------------------------------------------------------------
SIGNER = """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes

    def sign(key, data):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))

    def check(pub, sig, data):
        pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
"""


def test_cryptography_sign_and_verify_diffs():
    s = patch(SIGNER, 5, "ECC", "sign")
    v = patch(SIGNER, 8, "ECC", "verify")
    assert s.after.strip() == "return dsa_sign(key, data)" and s.template == "cryptography"
    assert v.after.strip() == "dsa_verify_or_raise(pub, data, sig)"          # argument order is swapped
    assert "+from pqc_sign import dsa_sign, dsa_sign_int" in s.diff and "+++ b/pqc_sign.py" in s.diff
    assert s.deps == ["dilithium-py>=1.0", "cryptography>=42"] and s.verified is False
    assert any("3309 bytes" in n for n in s.notes) and any("SLH-DSA" in n for n in s.notes)


def test_rsa_pss_sign_shape():
    src = "def f(key, d):\n    return key.sign(d, padding.PSS(mgf=m, salt_length=32), hashes.SHA256())\n"
    assert patcher.generate_patch(finding(2, "RSA", "sign"), src).after.strip() == "return dsa_sign(key, d)"


def test_sign_round_trip_ecdsa_to_mldsa(tmp_path):
    out = run_patched(tmp_path, SIGNER, [finding(5, "ECC", "sign"), finding(8, "ECC", "verify")], textwrap.dedent("""
        import m, pqc_sign
        from cryptography.exceptions import InvalidSignature
        pk, sk = pqc_sign.generate_signing_keypair()
        sig = m.sign(sk, b"hello")
        assert len(sig) == 3309
        m.check(pk, sig, b"hello")
        for bad in ((pk, sig, b"hellO"), (pk, sig[:-1] + bytes([sig[-1] ^ 1]), b"hello")):
            try:
                m.check(*bad)
            except InvalidSignature:
                pass
            else:
                raise SystemExit("tampered input was accepted")
        print("SIGN OK")
    """))
    assert "SIGN OK" in out


TEXTBOOK_SIGN = """
    def sign(digest, d, n):
        return pow(digest, d, n)
"""


def test_textbook_sign_round_trip(tmp_path):
    p = patch(TEXTBOOK_SIGN, 2, "RSA", "sign")
    assert p.after.strip() == "return dsa_sign_int(d, digest)"
    out = run_patched(tmp_path, TEXTBOOK_SIGN, [finding(2, "RSA", "sign")], textwrap.dedent("""
        import m, pqc_sign
        pk, sk = pqc_sign.generate_signing_keypair()
        sig = m.sign(123456789, sk, None)
        assert pqc_sign.dsa_verify_int(pk, 123456789, sig)
        assert not pqc_sign.dsa_verify_int(pk, 123456790, sig)
        print("TEXTBOOK SIGN OK")
    """))
    assert "TEXTBOOK SIGN OK" in out


def test_textbook_verify_is_refused_with_a_reason():
    p = patch("def check(sig, e, n):\n    return pow(sig, e, n)\n", 2, "RSA", "verify")
    assert p.status == "unsupported" and "dsa_verify_int" in p.notes[0]


def test_sign_helper_edge_cases():
    import patch_templates_py_sign as S
    ns = {}
    exec(compile(S.SIGN_HELPER_SOURCE, "pqc_sign.py", "exec"), ns)
    pk, sk = ns["generate_signing_keypair"]()
    assert ns["dsa_verify"](pk, b"x", b"") is False and ns["dsa_verify"](pk, b"x", b"junk") is False
    with pytest.raises(ValueError):
        ns["dsa_sign_int"](sk, -1)
    assert ns["dsa_verify_int"](pk, 0, ns["dsa_sign_int"](sk, 0))


# ---- key agreement -> ML-KEM-768 ---------------------------------------------------------------------
def test_kem_agreement_assignment_return_and_one_argument_forms():
    a = patch("def f(key, peer_pub):\n    shared = key.exchange(ec.ECDH(), peer_pub)\n    return shared\n", 2, "ECC", "key-agreement")
    assert a.after.strip() == "shared, kem_ct = kem_encapsulate(peer_pub)"
    r = patch("def f(key, peer):\n    return key.exchange(peer)\n", 2, "ECC", "key-agreement")
    assert r.after.strip() == "return kem_encapsulate(peer)" and any("unpack" in n for n in r.notes)
    d = patch("def f(priv, peer):\n    secret = priv.exchange(peer)\n", 2, "DH", "key-agreement")
    assert d.status == "generated"
    assert any("protocol change" in n for n in a.notes) and any("does not authenticate" in n for n in a.notes)
    assert "from pqc_hybrid import kem_encapsulate, kem_decapsulate" in a.new_source


def test_kem_agreement_inside_bigger_expression_is_refused():
    p = patch("def f(key, peer):\n    return hkdf(key.exchange(ec.ECDH(), peer))\n", 2, "ECC", "key-agreement")
    assert p.status == "unsupported" and "own assignment" in p.notes[0]


KEX = """
    def agree(key, peer_pub):
        return key.exchange(ec.ECDH(), peer_pub)
"""


def test_kem_agreement_both_sides_get_the_same_secret(tmp_path):
    out = run_patched(tmp_path, KEX, [finding(2, "ECC", "key-agreement")], textwrap.dedent("""
        import m, pqc_hybrid
        ek, dk = pqc_hybrid.generate_keypair()
        shared, kem_ct = m.agree(None, ek)
        assert len(shared) == 32 and len(kem_ct) == 1088
        assert pqc_hybrid.kem_decapsulate(dk, kem_ct) == shared
        other, _ = pqc_hybrid.generate_keypair()
        assert pqc_hybrid.kem_decapsulate(_, kem_ct) != shared
        print("KEM OK")
    """))
    assert "KEM OK" in out


# ---- AES-128 -> AES-256 ----------------------------------------------------------------------------------
AES_SRC = """
    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = os.urandom(16)
    aead = AESGCM(key)
"""


def test_aes_patch_changes_the_key_creation_line_not_the_cipher_line():
    p = patch(AES_SRC, 4, "AES", "encrypt")
    assert p.status == "generated" and p.edit_line == 3 and p.line == 4
    assert p.before.strip() == "key = os.urandom(16)" and p.after.strip() == "key = os.urandom(32)"
    assert "-key = os.urandom(16)" in p.diff and "pqc_" not in p.diff           # no helper file needed
    assert p.added_files == {} and p.deps == []
    assert any("re-encrypted" in n for n in p.notes)


@pytest.mark.parametrize("creation,expected", [
    ("key = get_random_bytes(16)", "key = get_random_bytes(32)"),
    ("key = secrets.token_bytes(16)", "key = secrets.token_bytes(32)"),
    ("key = AESGCM.generate_key(bit_length=128)", "key = AESGCM.generate_key(bit_length=256)"),
])
def test_aes_other_key_creation_forms(creation, expected):
    p = patch("%s\naead = AESGCM(key)\n" % creation, 2, "AES", "encrypt")
    assert p.status == "generated" and p.after == expected


@pytest.mark.parametrize("src,word", [
    ("def f(key):\n    return AESGCM(key)\n", "created elsewhere"),
    ("aead = AESGCM(b'0123456789abcdef')\n", "hard-coded"),
    ("key = os.urandom(32)\naead = AESGCM(key)\n", "already"),
    ("key = os.urandom(24)\naead = AESGCM(key)\n", "not 128"),
    ("key = os.urandom(16)\nkey = load()\naead = AESGCM(key)\n", "more than once"),
    ("f = Fernet(Fernet.generate_key())\n", "Fernet"),
])
def test_aes_cases_that_are_refused_say_why(src, word):
    line = len(src.strip().split("\n"))
    p = patcher.generate_patch(finding(line, "AES", "encrypt"), src)
    assert p.status == "unsupported" and word in p.notes[0]


def test_aes_ecb_note_is_added():
    p = patch("key = os.urandom(16)\nc = AES.new(key, AES.MODE_ECB)\n", 2, "AES", "encrypt", flags=["ECB"])
    assert any("ECB" in n for n in p.notes)


def test_aes_patched_key_is_256_bit_and_works(tmp_path):
    out = run_patched(tmp_path, AES_SRC, [finding(4, "AES", "encrypt")], textwrap.dedent("""
        import m, os
        assert len(m.key) == 32
        n = os.urandom(12)
        assert m.aead.decrypt(n, m.aead.encrypt(n, b"x", None), None) == b"x"
        print("AES OK")
    """))
    assert "AES OK" in out


# ---- SHA-1 / MD5 -> SHA-256 -------------------------------------------------------------------------------
@pytest.mark.parametrize("line_src,expected,imports", [
    ('h = hashlib.md5(data).hexdigest()', 'h = hashlib.sha256(data).hexdigest()', 0),
    ('h = hashlib.sha1(data)', 'h = hashlib.sha256(data)', 0),
    ("h = hashlib.new('md5', data)", "h = hashlib.new('sha256', data)", 0),
    ('h = hashlib.new("SHA-1", data)', 'h = hashlib.new("sha256", data)', 0),
    ('h = MD5.new(data)', 'h = SHA256.new(data)', 1),
    ('h = SHA1.new(data)', 'h = SHA256.new(data)', 1),
])
def test_hash_shapes(line_src, expected, imports):
    p = patcher.generate_patch(finding(2, "SHA", "hash"), "import hashlib\n%s\n" % line_src)
    assert p.status == "generated" and p.after == expected
    assert len(p.imports) == imports and p.added_files == {}
    assert any("password" in n for n in p.notes) and any("longer" in n for n in p.notes)


@pytest.mark.parametrize("line_src", ["h = hashlib.sha256(data)", "h = hashlib.sha3_256(data)", "h = other.md5(data)"])
def test_strong_or_unrelated_hash_is_not_patched(line_src):
    assert patcher.generate_patch(finding(2, "SHA", "hash"), "import hashlib\n%s\n" % line_src).status == "unsupported"


def test_hash_patch_runs(tmp_path):
    src = "import hashlib\n\ndef digest(b):\n    return hashlib.md5(b).hexdigest()\n"
    out = run_patched(tmp_path, src, [finding(4, "SHA", "hash", flags=["WEAK_HASH"])],
                      "import m, hashlib\nassert m.digest(b'x') == hashlib.sha256(b'x').hexdigest()\n"
                      "assert len(m.digest(b'x')) == 64\nprint('HASH OK')\n")
    assert "HASH OK" in out


# ---- several patches in one file merge cleanly ------------------------------------------------------------
def test_patches_in_one_file_merge_by_original_line_numbers(tmp_path):
    src = ("import os, hashlib\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
           "key = os.urandom(16)\naead = AESGCM(key)\nh = hashlib.sha1(b'x').hexdigest()\n"
           "def agree(k, peer):\n    return k.exchange(peer)\n")
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "m.py").write_text(src, encoding="utf-8")
    fs = [finding(4, "AES", "encrypt"), finding(4, "AES", "encrypt"), finding(5, "SHA", "hash"),
          finding(7, "ECC", "key-agreement")]
    patches = patcher.generate_patches(fs, str(proj))
    assert [p.status for p in patches] == ["generated"] * 4
    merged = patcher.merged_sources(patches, str(proj))["m.py"].split("\n")
    assert "key = os.urandom(32)" in merged and "h = hashlib.sha256(b'x').hexdigest()" in merged
    assert "    return kem_encapsulate(peer)" in merged
    assert merged.count("from pqc_hybrid import kem_encapsulate, kem_decapsulate") == 1
    compile("\n".join(merged), "m.py", "exec")


def test_fixture_findings_give_patches_for_every_planned_kind():
    import scanner
    root = ROOT / "tests" / "lang_fixtures" / "python"
    patches = patcher.generate_patches(scanner.scan(str(root)).findings, str(root))
    got = {(p.primitive, p.purpose) for p in patches if p.status == "generated"}
    assert {("RSA", "encrypt"), ("RSA", "decrypt"), ("RSA", "sign"), ("ECC", "sign"),
            ("ECC", "key-agreement"), ("SHA", "hash")} <= got


def test_already_strong_hash_says_so():
    p = patcher.generate_patch(finding(2, "SHA", "hash"), "import hashlib\nd = hashlib.sha256(x.encode()).hexdigest()\n")
    assert p.status == "unsupported" and "already a strong hash" in p.notes[0]
