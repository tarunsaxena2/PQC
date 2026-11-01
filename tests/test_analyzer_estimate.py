"""Tests for stego_analyzer/estimate.py: labelled estimates, never an attack and never a time."""
import json
from unittest import mock

import pytest

from src import q4_metrics
from src import risk_score as rs
from stego_analyzer import estimate as est


def _metrics_file(tmp_path, ns=(4, 5, 6)):
    records = []
    for n, n_mod in ((4, 15), (5, 21), (6, 35)):
        if n not in ns:
            continue
        measured = {"n": n, "n_mod": n_mod, "a": 2, "seed": 9, "qubits": 2 * n + 3, "gates_before": 800, "ops_before": {"h": 1},
                    "depth_after": 1000 + n, "size_after": 3000, "cx_after": 500 + n, "ops_after": {"cx": 500 + n}}
        with mock.patch.object(q4_metrics, "versions", return_value={"python": "3.12", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}):
            records.append(q4_metrics.make_record(measured))
    path = tmp_path / "metrics.json"
    path.write_text(json.dumps({"schema_version": 1, "records": records}), encoding="utf-8")
    return path


def test_the_two_logical_qubit_counts_for_rsa_2048():
    assert est.logical_qubits_beauregard(2048) == 4099 == rs.logical_qubits(2048)
    assert est.logical_qubits_gidney_ekera(2048) == 6189


def test_the_estimate_is_labelled_and_says_it_gives_no_time():
    out = est.estimate_shor(2048)
    assert out["state"] == "vulnerable_estimate" and "ESTIMATE" in out["label"] and "No time" in out["label"]
    assert any("No time to break" in line for line in out["limits"])


def test_no_time_to_break_appears_anywhere_in_the_estimate():
    text = json.dumps(est.estimate_shor(2048)).lower()
    assert not any(word in text for word in ("hours", "weeks", "days", " 8 hour"))
    assert not any("time" in key or "hour" in key for key in est.estimate_shor(2048))


def test_the_estimate_uses_the_same_engine_numbers_as_the_risk_score():
    out = est.estimate_shor(1024)
    assert out["f1"] == rs.f1("shor") == 100 and out["f2"] == pytest.approx(rs.f2(1024))
    assert out["logical_qubits_beauregard"] == 2051


def test_published_figures_are_flagged_for_checking_and_name_their_sources():
    published = est.estimate_shor(2048)["published"]
    assert [p["source"].split(",")[0] for p in published] == ["Gidney and Ekera", "Gidney"]
    assert all(p["verify_before_quoting"] and p["retrieved"] == "2026-10-31" for p in published)
    assert published[0]["physical_qubits"] == 20_000_000 and published[1]["physical_qubits_below"] == 1_000_000


def test_published_figures_are_shown_for_scale_only_at_other_sizes():
    assert all(p["scale_note"] == "for this size" for p in est.estimate_shor(2048)["published"])
    assert all("for scale only" in p["scale_note"] for p in est.estimate_shor(1024)["published"])


def test_a_toy_modulus_is_not_estimated_it_is_sent_to_the_shor_stage():
    out = est.estimate_for_modulus(21)
    assert out["state"] == "toy_use_shor_stage" and "Shor stage" in out["label"]
    assert est.estimate_for_modulus(35)["state"] == "toy_use_shor_stage"


def test_a_modulus_above_the_toy_limit_is_estimated_by_its_bit_length():
    out = est.estimate_for_modulus(221)
    assert out["state"] == "vulnerable_estimate" and out["modulus_bits"] == 8
    assert est.estimate_for_modulus(2 ** 1023 + 1)["modulus_bits"] == 1024


def test_toy_measurements_come_from_the_q4_metrics_and_are_not_extrapolated(tmp_path):
    rows = est.toy_measurements(_metrics_file(tmp_path))
    assert [r["n"] for r in rows] == [4, 5, 6] and all("no extrapolation" in r["label"] for r in rows)
    assert rows[0]["cx_total_estimate"] == (500 + 4) * 8
    assert est.estimate_shor(2048, _metrics_file(tmp_path))["toy_measurements"] == rows


def test_without_a_metrics_file_there_are_no_toy_measurements(tmp_path):
    assert est.toy_measurements(tmp_path / "missing.json") == []


def test_bad_sizes_are_rejected():
    for bad in (0, 3, -5):
        with pytest.raises(ValueError):
            est.estimate_shor(bad)
    with pytest.raises(ValueError):
        est.estimate_for_modulus(3)
    with pytest.raises(ValueError):
        est.estimate_grover(1)


@pytest.mark.parametrize("bits,effective,f1", [(256, 128, 10), (192, 96, 60), (128, 64, 60)])
def test_grover_halves_the_effective_key_length(bits, effective, f1):
    out = est.estimate_grover(bits)
    assert out["effective_bits"] == effective and out["f1"] == f1 and out["state"] == "weakened_estimate" and "ESTIMATE" in out["label"]


def test_the_estimate_module_uses_the_toy_limit_of_the_shor_stage():
    from stego_analyzer.quantum_stage import MAX_TOY_N
    assert est.estimate_for_modulus(MAX_TOY_N)["state"] == "toy_use_shor_stage"
    assert est.estimate_for_modulus(MAX_TOY_N + 1)["state"] == "vulnerable_estimate"
