"""Week 3: the migrator engine (src/migrator): libcst fixes, plan, apply, test runner, rollback, hybrid helper."""
import hashlib
import os
import zipfile

import pytest

pytest.importorskip("libcst")

from backend.engine_adapter import to_contract  # noqa: E402
from backend.scan_options import web_scan_options  # noqa: E402
from src.migrator import aes_fix, apply as applier, flow, hash_fix, plan, test_runner  # noqa: E402
from src.scanner import scan  # noqa: E402


def write(root, rel, text, newline="\n"):
    path = os.path.join(str(root), *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text.replace("\n", newline))
    return path


def read(root, rel):
    with open(os.path.join(str(root), *rel.split("/")), encoding="utf-8", newline="") as fh:
        return fh.read()


def tree_hash(root):
    out = {}
    for dirpath, _dirs, files in os.walk(str(root)):
        for name in files:
            full = os.path.join(dirpath, name)
            with open(full, "rb") as fh:
                out[os.path.relpath(full, str(root))] = hashlib.sha256(fh.read()).hexdigest()
    return out


def findings_for(root):
    return [to_contract(raw, scan_id=1, finding_id=i) for i, raw in enumerate(scan(str(root), web_scan_options()).findings, 1)]


# ---------------- hash_fix ----------------

def test_a_security_sha1_becomes_sha256_in_place():
    r = hash_fix.fix_hashes("import hashlib\n\ndef store(password):\n    return hashlib.sha1(password.encode()).hexdigest()  # keep me\n", "app/auth.py")
    assert "hashlib.sha256(password.encode()).hexdigest()  # keep me" in r.source
    assert [s.line for s in r.patched] == [4] and r.source.count("\n") == 4          # a comment survives, no line moves


def test_a_checksum_is_flagged_and_left_alone():
    r = hash_fix.fix_hashes("import hashlib\ndef file_checksum(data):\n    return hashlib.md5(data).hexdigest()\n")
    assert "hashlib.md5" in r.source and not r.patched and r.skipped[0].decision == "non-security"


def test_usedforsecurity_false_and_unclear_names_are_not_patched():
    r = hash_fix.fix_hashes("import hashlib\ndef a(d):\n    return hashlib.sha1(d, usedforsecurity=False)\ndef b(d):\n    return hashlib.md5(d)\n")
    assert not r.patched and [s.decision for s in r.skipped] == ["non-security", "unclear"]


def test_hashlib_new_with_a_literal_and_an_aliased_module():
    r = hash_fix.fix_hashes("import hashlib as hl\ndef sign_it(m):\n    return hl.new('SHA1', m)\n")
    assert "hl.new('sha256', m)" in r.source


def test_a_file_that_does_not_parse_comes_back_unchanged():
    r = hash_fix.fix_hashes("def broken(:\n    pass\n")
    assert r.source == "def broken(:\n    pass\n" and r.error and not r.patched


# ---------------- aes_fix ----------------

def test_a_fresh_16_byte_key_used_in_the_same_scope_becomes_32():
    code = "import os\nfrom Crypto.Cipher import AES\ndef enc(d):\n    key = os.urandom(16)\n    return AES.new(key, AES.MODE_GCM).encrypt(d)\n"
    r = aes_fix.fix_aes(code)
    assert "os.urandom(32)" in r.source and len(r.patched) == 1


def test_a_stored_or_unused_key_is_not_touched():
    code = "import os\nKEY = os.urandom(16)\ndef other():\n    k = os.urandom(16)\n    return k\n"
    assert aes_fix.fix_aes(code).source == code


def test_ecb_and_a_hardcoded_key_are_flagged_never_patched():
    code = "from Crypto.Cipher import AES\ndef f(d):\n    c = AES.new(b'0123456789abcdef', AES.MODE_ECB)\n    return c.encrypt(d)\n"
    r = aes_fix.fix_aes(code)
    assert r.source == code and not r.patched
    reasons = " ".join(s.reason for s in r.suggestions)
    assert "ECB" in reasons and "hard-coded" in reasons


def test_aesgcm_generate_key_128_becomes_256():
    r = aes_fix.fix_aes("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nk = AESGCM.generate_key(bit_length=128)\n")
    assert "bit_length=256" in r.source


# ---------------- plan (dry run) ----------------

PROJECT = ("import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import ec\n"
           "def hash_password(password):\n    return hashlib.sha1(password.encode()).hexdigest()\n"
           "def agree(priv, peer):\n    shared = priv.exchange(peer)\n    return shared\n"
           "def sign(key, data):\n    return key.sign(data, ec.ECDSA(None))\n")
FINDINGS = [
    {"id": 1, "file": "app/a.py", "line": 4, "algo": "SHA", "usage_purpose": "hash", "language": "python"},
    {"id": 2, "file": "app/a.py", "line": 6, "algo": "ECC", "usage_purpose": "key-agreement", "language": "python"},
    {"id": 3, "file": "app/a.py", "line": 9, "algo": "ECC", "usage_purpose": "sign", "language": "python"},
]


def test_plan_has_one_item_per_level_and_changes_nothing_on_disk(tmp_path):
    write(tmp_path, "app/a.py", PROJECT)
    before = tree_hash(tmp_path)
    items = {i["level"]: i for i in plan.build_plan(str(tmp_path), FINDINGS)}
    assert sorted(items) == ["A", "B", "C"]
    assert items["A"]["applicable"] and items["B"]["applicable"] and not items["C"]["applicable"]
    assert items["A"]["default_selected"] and not items["B"]["default_selected"]
    assert "hashlib.sha256" in items["A"]["diff"] and "kem_encapsulate" in items["B"]["diff"] and items["C"]["diff"] == ""
    assert "3309" in items["C"]["suggestions"][0]["text"]                         # signatures: suggestion only, with the sizes
    assert [i["finding_ids"] for i in (items["A"], items["B"], items["C"])] == [[1], [2], [3]]
    assert tree_hash(tmp_path) == before                                          # a dry run writes nothing


def test_a_non_python_file_gets_a_single_suggestion_item(tmp_path):
    write(tmp_path, "src/Main.java", "class Main {}\n")
    items = plan.build_plan(str(tmp_path), [{"id": 9, "file": "src/Main.java", "line": 1, "algo": "RSA", "language": "java"}])
    assert len(items) == 1 and items[0]["level"] == "C" and "only available for Python" in items[0]["suggestions"][0]["text"]


# ---------------- apply ----------------

def test_apply_a_only_leaves_the_original_untouched(tmp_path):
    src, dest = tmp_path / "src", tmp_path / "out"
    write(src, "app/a.py", PROJECT)
    before = tree_hash(src)
    res = applier.apply_selected(str(src), str(dest), ["app/a.py#A"], FINDINGS)
    assert tree_hash(src) == before                                                # the original is never written
    assert "hashlib.sha256" in read(dest, "app/a.py") and "exchange(peer)" in read(dest, "app/a.py")
    assert res["changed_files"] == ["app/a.py"] and not os.path.exists(os.path.join(str(dest), "app", "pqc_hybrid.py"))


def test_apply_b_adds_the_hybrid_helper_and_a_plus_b_keep_both_edits(tmp_path):
    src, dest = tmp_path / "src", tmp_path / "out"
    write(src, "app/a.py", PROJECT)
    res = applier.apply_selected(str(src), str(dest), ["app/a.py#A", "app/a.py#B"], FINDINGS, verify=False)
    text = read(dest, "app/a.py")
    assert "sha256" in text and "kem_encapsulate(peer)" in text and "from pqc_hybrid import" in text
    assert "X25519 + ML-KEM-768" in read(dest, "app/pqc_hybrid.py")
    assert [r["status"] for r in res["results"]] == ["applied", "applied"] and res["added_files"] == ["app/pqc_hybrid.py"]


def test_suggestion_only_and_unknown_items_are_refused(tmp_path):
    write(tmp_path / "src", "app/a.py", PROJECT)
    with pytest.raises(applier.SelectionError, match="suggestion-only"):
        applier.apply_selected(str(tmp_path / "src"), str(tmp_path / "o1"), ["app/a.py#C"], FINDINGS)
    with pytest.raises(applier.SelectionError, match="unknown"):
        applier.apply_selected(str(tmp_path / "src"), str(tmp_path / "o2"), ["nope.py#A"], FINDINGS)


def test_crlf_line_endings_are_kept(tmp_path):
    write(tmp_path / "src", "app/a.py", PROJECT, newline="\r\n")
    applier.apply_selected(str(tmp_path / "src"), str(tmp_path / "out"), ["app/a.py#A", "app/a.py#B"], FINDINGS, verify=False)
    text = read(tmp_path / "out", "app/a.py")
    assert "\r\n" in text and "\n" not in text.replace("\r\n", "")


# ---------------- test runner and rollback ----------------

TEST_PROJECT = {
    "app/__init__.py": "",
    "app/auth.py": "import hashlib\n\ndef hash_password(password):\n    return hashlib.sha1(password.encode()).hexdigest()\n",
}
AUTH_FINDING = [{"id": 1, "file": "app/auth.py", "line": 4, "algo": "SHA", "usage_purpose": "hash", "language": "python"}]


def project(tmp_path, test_body):
    src = tmp_path / "src"
    for rel, text in TEST_PROJECT.items():
        write(src, rel, text)
    write(src, "tests/test_auth.py", "from app.auth import hash_password\n\n" + test_body)
    return src


def test_a_patch_that_keeps_the_tests_green_is_kept_and_zipped(tmp_path):
    src = project(tmp_path, "def test_same_input_same_hash():\n    assert hash_password('x') == hash_password('x')\n")
    out = flow.migrate(str(src), str(tmp_path / "out"), AUTH_FINDING, ["app/auth.py#A"], timeout=60)
    assert out["status"] == "applied" and out["tests"]["baseline"]["status"] == "passed" and out["tests"]["patched"]["status"] == "passed"
    with zipfile.ZipFile(out["zip_path"]) as z:
        assert b"sha256" in z.read("app/auth.py")


def test_a_deliberately_breaking_patch_is_rolled_back_with_a_reason(tmp_path):
    src = project(tmp_path, "def test_sha1_length():\n    assert len(hash_password('x')) == 40\n")        # breaks on SHA-256 (64)
    steps = []
    out = flow.migrate(str(src), str(tmp_path / "out"), AUTH_FINDING, ["app/auth.py#A"], timeout=60, on_step=steps.append)
    assert out["status"] == "rolled_back" and "rolled back" in out["reason"] and out["tests"]["patched"]["status"] == "failed"
    assert not os.path.exists(str(tmp_path / "out" / "patched")) and out["zip_path"] is None
    assert "sha1" in read(src, "app/auth.py") and steps == ["applying", "testing"]                      # original untouched


def test_tests_that_already_fail_cannot_roll_anything_back(tmp_path):
    src = project(tmp_path, "def test_broken():\n    assert False\n")
    out = flow.migrate(str(src), str(tmp_path / "out"), AUTH_FINDING, ["app/auth.py#A"], timeout=60)
    assert out["status"] == "applied" and any("already failed" in w for w in out["warnings"])


def test_a_project_without_tests_is_kept_with_a_warning(tmp_path):
    write(tmp_path / "src", "app/auth.py", TEST_PROJECT["app/auth.py"])
    out = flow.migrate(str(tmp_path / "src"), str(tmp_path / "out"), AUTH_FINDING, ["app/auth.py#A"])
    assert out["status"] == "applied" and any("no tests" in w for w in out["warnings"])


def test_nothing_applicable_returns_nothing_applied(tmp_path):
    write(tmp_path / "src", "app/auth.py", "import hashlib\ndef etag(d):\n    return hashlib.sha1(d).hexdigest()\n")
    out = flow.migrate(str(tmp_path / "src"), str(tmp_path / "out"), [{"id": 1, "file": "app/auth.py", "line": 3, "algo": "SHA",
                                                                       "usage_purpose": "hash", "language": "python"}], [], run_tests=False)
    assert out["status"] == "nothing_applied"


def test_runner_reports_timeout_and_disabled(tmp_path, monkeypatch):
    write(tmp_path, "test_slow.py", "import time\n\ndef test_slow():\n    time.sleep(10)\n")
    assert test_runner.run_project_tests(str(tmp_path), timeout=1)["status"] == "timeout"
    monkeypatch.setenv("PQC_RUN_TESTS", "0")
    assert test_runner.run_project_tests(str(tmp_path))["status"] == "disabled"


def test_runner_does_not_pass_server_secrets_to_the_project(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_SECRET_FOR_TEST", "hunter2")
    write(tmp_path, "test_env.py", "import os\n\ndef test_secret_is_not_visible():\n    assert 'PQC_SECRET_FOR_TEST' not in os.environ\n")
    assert test_runner.run_project_tests(str(tmp_path), timeout=60)["status"] == "passed"


# ---------------- a real scan end to end ----------------

def test_findings_from_a_real_scan_drive_the_plan(tmp_path):
    write(tmp_path, "app/auth.py", "import hashlib\n\ndef hash_password(password):\n    return hashlib.sha1(password.encode()).hexdigest()\n")
    items = plan.build_plan(str(tmp_path), findings_for(tmp_path))
    assert [i["id"] for i in items if i["applicable"]] == ["app/auth.py#A"]


# ---------------- patch_verify in the pipeline ----------------

KEX_CODE = "from cryptography.hazmat.primitives.asymmetric import ec\n\n\ndef agree(priv, peer):\n    shared = priv.exchange(ec.ECDH(), peer)\n    return shared\n"
KEX_FINDING = [{"id": 1, "file": "app/kex.py", "line": 5, "algo": "ECC", "usage_purpose": "key-agreement", "language": "python"}]


def test_level_b_patches_go_through_patch_verify(tmp_path):
    pytest.importorskip("kyber_py")
    pytest.importorskip("dilithium_py")
    write(tmp_path / "src", "app/kex.py", KEX_CODE)
    res = applier.apply_selected(str(tmp_path / "src"), str(tmp_path / "out"), ["app/kex.py#B"], KEX_FINDING, verify=True)
    assert res["results"][0]["status"] == "applied" and res["results"][0]["verified"] is True


def test_when_the_harness_cannot_run_the_patch_is_applied_but_marked_unverified(tmp_path, monkeypatch):
    import patch_verify
    monkeypatch.setattr(patch_verify, "missing_required", lambda: ["kyber_py"])
    write(tmp_path / "src", "app/kex.py", KEX_CODE)
    out = flow.migrate(str(tmp_path / "src"), str(tmp_path / "out"), KEX_FINDING, ["app/kex.py#B"], run_tests=False)
    assert out["status"] == "applied" and any("without the equivalence check" in w for w in out["warnings"])


def test_a_failed_equivalence_check_skips_that_item(tmp_path, monkeypatch):
    monkeypatch.setattr(applier, "verify_b", lambda patches: (False, "line 5: round trip failed"))
    write(tmp_path / "src", "app/kex.py", KEX_CODE)
    res = applier.apply_selected(str(tmp_path / "src"), str(tmp_path / "out"), ["app/kex.py#B"], KEX_FINDING)
    assert res["results"][0]["status"] == "skipped" and "equivalence" in res["results"][0]["reason"]
    assert "exchange(ec.ECDH(), peer)" in read(tmp_path / "out", "app/kex.py")                # the file stays as it was


def test_without_libcst_level_a_disappears_with_a_notice_and_nothing_crashes(tmp_path, monkeypatch):
    monkeypatch.setattr(plan, "fix_hashes", None)
    monkeypatch.setattr(plan, "fix_aes", None)
    monkeypatch.setattr(plan, "LIBCST_ERROR", "No module named 'libcst'")
    write(tmp_path, "app/a.py", PROJECT)
    levels = sorted(i["level"] for i in plan.build_plan(str(tmp_path), FINDINGS))
    assert "A" not in levels and "B" in levels
    assert "pip install libcst" in plan.notices()[0]
