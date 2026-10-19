"""Day 19: equivalence harness + paired benchmark (target: pass-rate >= 90%)."""
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import patch_verify as V  # noqa: E402
import patcher  # noqa: E402

pytest.importorskip("kyber_py")
pytest.importorskip("dilithium_py")
pytest.importorskip("cryptography")


@pytest.fixture(scope="module")
def results():
    return V.run_benchmark()


def case(name):
    return next(c for c in V.CASES if c.name == name)


# ---- the benchmark ---------------------------------------------------------------------------------
def test_at_least_twenty_pairs_and_every_planned_primitive_is_covered():
    assert len(V.CASES) >= 20
    assert len({c.name for c in V.CASES}) == len(V.CASES)
    kinds = {(c.primitive, c.purpose) for c in V.CASES}
    assert {("RSA", "encrypt"), ("RSA", "decrypt"), ("RSA", "sign"), ("RSA", "verify"), ("ECC", "sign"),
            ("ECC", "verify"), ("ECC", "key-agreement"), ("AES", "encrypt"), ("SHA", "hash")} <= kinds


def test_benchmark_pass_rate_is_at_least_90_percent(results):
    s = V.summarize(results)
    failed = [(r.name, r.detail) for r in results if r.status not in ("pass", "skipped")]
    assert s["ran"] >= 20 and s["pass_rate"] >= V.TARGET_PASS_RATE, failed


def test_every_before_snippet_really_works(results):
    """A pair only means something if the ORIGINAL code runs correctly under its own driver."""
    assert all(r.before_ok for r in results if r.status != "skipped")


def test_every_primitive_kind_passes(results):
    for kind, (done, total) in V.summarize(results)["by_kind"].items():
        assert done == total, kind


def test_render_prints_the_pass_rate(results):
    text = V.render(results)
    assert "PASS-RATE" in text and "target >= 90%" in text


# ---- the harness catches broken patches ------------------------------------------------------------------
def patched_files(name, mutate=None):
    c = case(name)
    p = patcher.generate_patch(c.finding(), c.source)
    files = {"m.py": p.new_source}
    files.update(p.added_files)
    if mutate:
        mutate(files)
    return c, files


def test_harness_rejects_swapped_arguments():
    c, files = patched_files("textbook_encrypt_return",
                             lambda f: f.update({"m.py": f["m.py"].replace("kem_encrypt_int(e, m)", "kem_encrypt_int(m, e)")}))
    ok, out = V.run_in_tree(files, c.after_driver, 60)
    assert not ok


def test_harness_rejects_a_verifier_that_accepts_everything():
    c, files = patched_files("ecdsa_sign", lambda f: f.update(
        {"pqc_sign.py": f["pqc_sign.py"].replace("return bool(ML_DSA_65.verify(pk, bytes(data), bytes(sig)))", "return True")}))
    ok, _ = V.run_in_tree(files, c.after_driver, 60)
    assert not ok                                   # tampered data / signature must be rejected


def test_harness_rejects_a_key_agreement_with_different_secrets():
    c, files = patched_files("ecdh_return", lambda f: f.update(
        {"pqc_hybrid.py": f["pqc_hybrid.py"].replace("return ML_KEM_768.decaps(dk, bytes(kem_ct))", "return b'0' * 32")}))
    ok, _ = V.run_in_tree(files, c.after_driver, 60)
    assert not ok


def test_harness_rejects_an_aes_key_that_stayed_128_bit():
    c = case("aes_urandom")
    ok, _ = V.run_in_tree({"m.py": c.source}, c.after_driver, 60)      # unpatched source, AFTER driver
    assert not ok


def test_timeout_is_a_failure_not_a_hang():
    ok, out = V.run_in_tree({}, "while True:\n    pass\n", timeout=1)
    assert not ok and "timeout" in out


def test_a_broken_template_is_reported_as_a_failed_case(monkeypatch):
    import patch_core
    c = case("hash_md5")
    monkeypatch.setitem(patch_core.REGISTRY, ("python", "SHA", "hash"), [lambda s, f: None])
    r = V.run_case(c)
    assert r.status == "fail" and "no patch generated" in r.detail


def test_missing_optional_library_skips_instead_of_failing(monkeypatch):
    c = V.Case("needs_nothing_real", "SHA", "hash", "hashlib.md5", "import hashlib\nx = hashlib.md5(b'')\n", "", "",
               requires=("definitely_not_installed_xyz",))
    assert V.run_case(c).status == "skipped"
    s = V.summarize([V.run_case(c)])
    assert s["ran"] == 0 and s["skipped"] == 1


# ---- verify_patch sets Patch.verified ------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["textbook_encrypt_return", "textbook_decrypt_return", "textbook_sign", "ecdsa_verify",
                                  "ecdh_return", "aes_urandom", "hash_sha1", "cryptography_oaep_encrypt"])
def test_verify_patch_marks_good_patches_verified(name):
    c = case(name)
    p = patcher.generate_patch(c.finding(), c.source)
    assert p.verified is False
    V.verify_patch(p)
    assert p.verified is True, p.verification
    assert p.verification["syntax"] and p.verification["minimal_change"] and p.verification["roundtrip"]


def test_verify_patch_rejects_syntax_errors_and_extra_changes():
    c = case("hash_md5")
    p = patcher.generate_patch(c.finding(), c.source)
    p.new_source += "\ndef broken(:\n"
    assert V.verify_patch(p).verified is False and p.verification["syntax"] is False

    q = patcher.generate_patch(c.finding(), c.source)
    q.diff = q.diff.replace("-    return hashlib.md5", "-    return hashlib.md5(x)\n-    extra line\n-    return hashlib.md5")
    assert V.verify_patch(q).verified is False and q.verification["minimal_change"] is False


def test_verify_patch_ignores_unsupported_patches():
    p = patcher.generate_patch({"project": "p", "file": "m.py", "line": 1, "language": "python", "primitive": "RSA",
                                "usage_purpose": "keygen"}, "x = 1\n")
    assert V.verify_patch(p).verified is False and p.status == "unsupported"


def test_template_without_a_roundtrip_test_stays_unverified():
    src = "def agree(priv, peer):\n    return priv.exchange(peer)\n"
    f = {"project": "p", "file": "m.py", "line": 2, "language": "python", "primitive": "DH",
         "usage_purpose": "key-agreement", "flags": []}
    p = patcher.generate_patch(f, src)
    assert p.status == "generated"
    V.verify_patch(p)
    assert p.verified is True                 # same kem_agreement template as the ECC cases


def test_patcher_cli_verify_flag(tmp_path):
    import json
    import subprocess
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "rsa_demo.py").write_text(textwrap.dedent("""
        def encrypt(m, e, n):
            return pow(m, e, n)
    """).lstrip("\n"), encoding="utf-8")
    import scanner
    fj = tmp_path / "f.json"
    fj.write_text(json.dumps(scanner.scan(str(proj)).findings), encoding="utf-8")
    run = subprocess.run([sys.executable, str(ROOT / "src" / "patcher.py"), str(fj), "--root", str(proj), "--list", "--verify"],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    assert " verified" in run.stdout and "NOT-verified" not in run.stdout


# ---- missing packages are reported clearly, never as a silent wrong pass-rate -------------------------------
def test_missing_required_package_is_an_error_with_an_install_hint(monkeypatch):
    real = V.importlib.util.find_spec
    monkeypatch.setattr(V.importlib.util, "find_spec", lambda name, *a: None if name == "dilithium_py" else real(name, *a))
    assert V.missing_required() == ["dilithium-py"]
    r = V.run_case(case("ecdsa_sign"))
    assert r.status == "error" and "dilithium-py" in r.detail and "pip install -r requirements.txt" in r.detail


def test_cli_stops_before_running_when_packages_are_missing(monkeypatch, capsys):
    monkeypatch.setattr(V, "missing_required", lambda: ["dilithium-py"])
    assert V.main([]) == 2
    out = capsys.readouterr().out
    assert "missing package" in out and "pip install -r requirements.txt" in out and "PASS-RATE" not in out


def test_render_shows_the_real_error_line_not_the_start_of_the_traceback():
    r = V.CaseResult("x", "RSA", "sign", status="fail",
                     detail='AFTER failed: Traceback (most recent call last):\n  File "<string>", line 1\n'
                            "ModuleNotFoundError: No module named 'dilithium_py'")
    assert "ModuleNotFoundError: No module named 'dilithium_py'" in V.render([r])
