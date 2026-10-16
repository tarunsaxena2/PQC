"""Website logic: roadmap phases, recommendations, analysis and Shor helpers."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "notebook"))
import scanner  # noqa: E402
from pqcweb import analysis, shor  # noqa: E402


def m(**kw):
    base = {"primitive": "RSA", "canonical_primitive": "RSA", "usage_purpose": "unknown",
            "flags": [], "classically_weak": False, "key_size": None, "size_used_bits": None}
    base.update(kw)
    return base


@pytest.mark.parametrize("finding,phase", [
    (m(primitive="RNG", canonical_primitive=None), 0),
    (m(flags=["PKCS1_V15"], usage_purpose="encrypt"), 0),
    (m(flags=["NO_PADDING"]), 0),
    (m(primitive="SHA", canonical_primitive="SHA", flags=["WEAK_HASH"]), 0),
    (m(primitive="AES", canonical_primitive="AES", flags=["ECB"]), 0),
    (m(classically_weak=True, size_warning="RSA-512 is factorable today"), 0),
    (m(usage_purpose="encrypt"), 1),
    (m(primitive="ECC", canonical_primitive="ECC", usage_purpose="key-agreement"), 1),
    (m(usage_purpose="unknown"), 1),
    (m(primitive="DH", canonical_primitive="DH", usage_purpose="keygen"), 1),
    (m(usage_purpose="sign"), 2),
    (m(primitive="ECC", canonical_primitive="ECC", usage_purpose="verify"), 2),
    (m(primitive="AES", canonical_primitive="AES", key_size=256), 3),
    (m(primitive="SHA", canonical_primitive="SHA"), 3),
])
def test_phase_rules(finding, phase):
    assert analysis.phase_of(finding)[0] == phase


def test_unknown_purpose_is_called_out_in_the_reason():
    assert "not determined" in analysis.phase_of(m(usage_purpose="unknown"))[1]


def test_signature_never_gets_ml_kem():
    rec = analysis.recommend(m(usage_purpose="sign"))
    assert "ML-DSA" in rec and "ML-KEM" not in rec
    assert "ML-KEM-768" in analysis.recommend(m(usage_purpose="encrypt"))
    both = analysis.recommend(m(usage_purpose="unknown"))
    assert "ML-KEM" in both and "ML-DSA" in both


def test_symmetric_and_hash_recommendations():
    aes = dict(primitive="AES", canonical_primitive="AES")
    assert "AES-256-GCM" in analysis.recommend(m(key_size=128, size_used_bits=128, **aes))
    assert "ECB" in analysis.recommend(m(key_size=256, size_used_bits=256, **aes))
    sha = dict(primitive="SHA", canonical_primitive="SHA")
    assert "SHA-256" in analysis.recommend(m(flags=["WEAK_HASH"], **sha))
    assert "CSPRNG" in analysis.recommend(m(primitive="RNG", canonical_primitive=None))


def test_analyse_demo_repo():
    a = analysis.analyse(scanner.scan_path(str(ROOT / "demo" / "sample_repo")))
    assert len(a["mapped"]) == 9 and a["unmapped"] == []
    assert a["cbom"]["entries"]
    assert sum(analysis.phase_counts(a["mapped"]).values()) == 9
    assert all(x["recommendation"] and x["phase_reason"] for x in a["mapped"])


def test_analyse_survives_rng_findings_and_a_broken_finding():
    findings = scanner.scan_path(str(ROOT / "tests" / "lang_fixtures" / "java"))
    findings.append({"file": "x.java", "line": 1})                 # missing everything
    a = analysis.analyse(findings)
    assert len(a["mapped"]) == len(findings) and a["unmapped"] == []
    assert any(x["phase"] == 0 and x["primitive"] == "RNG" for x in a["mapped"])
    broken = a["mapped"][-1]
    assert broken["phase"] == 3 and "manual review" in broken["phase_reason"]
    assert broken["recommendation"] == "Manual review"
    assert "primitive" not in findings[-1]                         # caller's data untouched


def test_analyse_empty_scan():
    a = analysis.analyse([])
    assert a["mapped"] == [] and a["cbom"]["entries"] == []


def test_logical_qubits_formula():
    assert shor.logical_qubits(2048) == 4099
    assert shor.logical_qubits(15) == 33
    with pytest.raises(ValueError):
        shor.logical_qubits(0)


def test_saved_results():
    cases = shor.load_saved()
    assert {c["N"] for c in cases} == {15, 21}
    assert all(0 < shor.success_rate(c) < 1 for c in cases)
    assert shor.load_saved(str(ROOT / "no_such_file.json")) == []


def test_run_demo_on_the_simulator():
    pytest.importorskip("qiskit_aer")
    r15 = shor.run_demo(15, 128)
    assert r15["shots"] == 128 and r15["successes"] > 0 and r15["factors"] == (3, 5)
    r21 = shor.run_demo(21, 256)
    assert r21["successes"] > 0 and r21["factors"] == (3, 7)
    with pytest.raises(ValueError):
        shor.run_demo(35, 64)
