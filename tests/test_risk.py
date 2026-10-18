"""Day 15: composite risk score - unit, monotonicity and ordering tests."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import quantum_mapper as qm  # noqa: E402
import risk  # noqa: E402
import scanner  # noqa: E402
from risk import RiskParams, score_finding, score_all  # noqa: E402


def mapped(primitive, purpose="encrypt", file="svc/a.py", key_size=None, flags=(), callers=0):
    f = {"primitive": primitive, "usage_purpose": purpose, "file": file, "line": 1,
         "language": "python", "pattern_id": "x", "snippet": "", "confidence": "high",
         "flags": list(flags), "key_size": key_size, "caller_count": callers}
    return qm.map_finding(f)


def S(m, **kw):
    return score_finding(m, RiskParams(**kw))["score"]


# ---- 1. monotonicity -----------------------------------------------------------------------
@pytest.mark.parametrize("prim,purpose", [("RSA", "encrypt"), ("RSA", "sign"), ("ECC", "key-agreement"),
                                          ("AES", "encrypt"), ("SHA", "hash")])
def test_sensitivity_never_lowers_score(prim, purpose):
    m = mapped(prim, purpose, key_size=2048 if prim == "RSA" else None)
    scores = [S(m, sensitivity=s / 10) for s in range(11)]
    assert scores == sorted(scores)


def test_shelf_life_never_lowers_score():
    m = mapped("RSA", "encrypt", key_size=2048)
    scores = [S(m, shelf_life_years=y) for y in range(0, 31)]
    assert scores == sorted(scores)


def test_callers_never_lower_score():
    scores = [S(mapped("RSA", "encrypt", key_size=2048, callers=c)) for c in range(0, 15)]
    assert scores == sorted(scores)


# ---- 2. confidentiality outranks signatures -------------------------------------------------
@pytest.mark.parametrize("prim", ["RSA", "ECC"])
def test_confidentiality_above_signature(prim):
    size = 2048 if prim == "RSA" else 256
    enc = "encrypt" if prim == "RSA" else "key-agreement"
    a = S(mapped(prim, enc, key_size=size))
    b = S(mapped(prim, "sign", key_size=size))
    assert a > b


def test_signature_has_no_hndl_term():
    r = score_finding(mapped("RSA", "sign", key_size=2048), RiskParams(shelf_life_years=50))
    assert r["components"]["H"] == 0.0


# ---- 3. classically weak findings are High or Critical ---------------------------------------
@pytest.mark.parametrize("prim,purpose,flags,size", [
    ("RSA", "encrypt", ["NO_PADDING"], 2048),
    ("AES", "encrypt", ["ECB"], 128),
    ("SHA", "hash", ["WEAK_HASH"], None),
    ("RSA", "keygen", ["SMALL_KEY"], 1024),
])
def test_classically_weak_is_high_or_critical(prim, purpose, flags, size):
    r = score_finding(mapped(prim, purpose, key_size=size, flags=flags, file="tests/x.py"),
                      RiskParams(sensitivity=0.0))
    assert r["band"] in ("High", "Critical")


# ---- 4. unknown size never crashes, is flagged ------------------------------------------------
@pytest.mark.parametrize("prim", ["RSA", "ECC", "DH", "DSA", "AES", "SHA"])
def test_unknown_size_is_flagged_not_fatal(prim):
    r = score_finding(mapped(prim, "encrypt", key_size=None))
    assert 0 <= r["score"] <= 100
    if prim in ("RSA", "ECC", "DH", "DSA"):
        assert r["assumed_size"] is True and r["notes"]


# ---- 5. qubit factor, bands, ranges -----------------------------------------------------------
def test_qubit_factor_is_log_scaled_and_bounded():
    f = [risk.qubit_factor(risk.shor_qubits("RSA", b)) for b in (512, 1024, 2048, 4096, 15360)]
    assert f == sorted(f, reverse=True)
    assert f[0] == pytest.approx(1.0) and f[-1] == pytest.approx(risk.QUBIT_FACTOR_MIN)
    assert risk.qubit_factor(None) == 1.0


def test_smaller_rsa_key_scores_higher():
    assert S(mapped("RSA", "encrypt", key_size=1024)) > S(mapped("RSA", "encrypt", key_size=4096))


def test_shor_beats_grover_at_defaults():
    assert S(mapped("RSA", "encrypt", key_size=2048)) > S(mapped("AES", "encrypt", key_size=256))
    assert S(mapped("AES", "encrypt", key_size=128)) > S(mapped("AES", "encrypt", key_size=256))


def test_bands():
    assert [risk.band_of(x) for x in (0, 34.9, 35, 59.9, 60, 79.9, 80, 100)] == \
        ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


@pytest.mark.parametrize("sens", [0.0, 1.0])
def test_score_always_within_0_100(sens):
    worst = mapped("RSA", "encrypt", key_size=512, flags=["NO_PADDING", "SMALL_KEY", "HARDCODED_KEY"],
                   file="api/auth.py", callers=50)
    r = score_finding(worst, RiskParams(sensitivity=sens, shelf_life_years=100))
    assert 0 <= r["score"] <= 100


def test_exposure_path_heuristic():
    hi = S(mapped("RSA", "encrypt", key_size=2048, file="auth/login.py"))
    lo = S(mapped("RSA", "encrypt", key_size=2048, file="tests/test_login.py"))
    assert hi > lo


# ---- 6. score_all on a real scan: ranked, no crash --------------------------------------------
def test_score_all_on_fixtures_is_ranked():
    res = scanner.scan(str(ROOT / "tests" / "lang_fixtures"))
    rows = [qm.map_finding(dict(f)) for f in res.findings]
    out = score_all(rows)
    assert len(out) == len(rows) > 50
    assert [r["risk_rank"] for r in out] == list(range(1, len(out) + 1))
    scores = [r["risk_score"] for r in out]
    assert scores == sorted(scores, reverse=True)
    assert all(r["risk_band"] in ("Critical", "High", "Medium", "Low") for r in out)
    assert rows[0].get("risk_score") is None          # input was not modified


# ---- 7. keys that ordinary computers already break are Critical ---------------------------------
@pytest.mark.parametrize("prim,size", [("RSA", 256), ("RSA", 511), ("DSA", 256)])
def test_practically_breakable_key_is_critical(prim, size):
    r = score_finding(mapped(prim, "keygen", key_size=size, file="tests/x.py"), RiskParams(sensitivity=0.0))
    assert r["band"] == "Critical" and any("breakable" in n for n in r["notes"])


def test_normal_and_assumed_sizes_are_not_forced_critical():
    assert score_finding(mapped("RSA", "keygen", key_size=2048))["band"] != "Critical"
    r = score_finding(mapped("RSA", "encrypt", key_size=None))      # size unknown -> assumed 2048
    assert r["band"] != "Critical"
