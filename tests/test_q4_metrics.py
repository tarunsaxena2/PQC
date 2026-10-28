"""Tests for src/q4_metrics.py (the compile step needs Qiskit and is tested in test_q4_qiskit.py)."""
import copy
import json
from unittest import mock

import pytest

from src import q4_metrics as q4

MEASURED = {"n": 4, "n_mod": 15, "a": 7, "seed": 123, "qubits": 11, "gates_before": 770, "ops_before": {"h": 180},
            "depth_after": 900, "size_after": 2000, "cx_after": 600, "ops_after": {"cx": 600, "u": 1400}}


def _record(measured=None, n=None):
    measured = dict(MEASURED, **(measured or {}))
    if n:
        measured.update(n=n, qubits=2 * n + 3)
    with mock.patch.object(q4, "versions", return_value={"python": "3.12", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}):
        return q4.make_record(measured)


@pytest.mark.parametrize("n,n_mod", list(q4.CASES.items()))
def test_every_block_has_2n_plus_3_qubits(n, n_mod):
    gl, qubits = q4.build_block(n_mod, q4.DEFAULT_A[n_mod])
    assert qubits == 2 * n + 3 == gl.n and n_mod.bit_length() == n and len(gl) > 500


def test_the_blocks_grow_with_n():
    sizes = [len(q4.build_block(n_mod, q4.DEFAULT_A[n_mod])[0]) for n_mod in q4.CASES.values()]
    assert sizes == sorted(sizes) and len(set(sizes)) == 3


def test_a_record_is_valid_and_json():
    rec = _record()
    assert q4.validate_record(rec) == []
    json.dumps(rec)
    assert rec["label"].startswith("Qiskit transpiler") and rec["before"]["matches_formula"] is True


def test_the_extrapolation_is_labelled_an_estimate_and_is_2n_times_the_block():
    est = _record()["estimate"]
    assert "ESTIMATE" in est["label"] and est["rounds"] == 8 and est["cx_total"] == 600 * 8 and est["depth_total"] == 900 * 8


@pytest.mark.parametrize("change,message", [
    ({"label": "Aer simulator, toy size"}, "label"),
    ({"seed_transpiler": "1"}, "seed_transpiler"),
])
def test_bad_top_level_values_are_invalid(change, message):
    rec = _record()
    rec.update(change)
    assert any(message in p for p in q4.validate_record(rec))


def test_wrong_qubits_wrong_estimate_and_unlabelled_estimate_are_invalid():
    rec = _record()
    rec["before"]["qubits"] = 12
    assert "qubits do not match 2n + 3" in q4.validate_record(rec)
    rec = _record()
    rec["estimate"]["cx_total"] += 1
    assert "estimate.cx_total must be cx x 2n" in q4.validate_record(rec)
    rec = _record()
    rec["estimate"]["label"] = "measured"
    assert "the extrapolation must be labelled ESTIMATE" in q4.validate_record(rec)


def test_missing_keys_and_versions_are_reported():
    rec = _record()
    del rec["after"]
    assert "missing key: after" in q4.validate_record(rec)
    rec = _record()
    rec["versions"]["qiskit"] = ""
    assert "versions.qiskit is missing" in q4.validate_record(rec)


def test_append_and_load_round_trip(tmp_path):
    path = tmp_path / "sub" / "quantum_metrics.json"
    q4.append_metrics(_record(n=4), path)
    q4.append_metrics(_record(n=5), path)
    assert [r["problem"]["n"] for r in q4.load_metrics(path)] == [4, 5]
    assert [p.name for p in path.parent.iterdir()] == ["quantum_metrics.json"]


def test_an_invalid_record_is_not_written(tmp_path):
    path = tmp_path / "quantum_metrics.json"
    rec = _record()
    rec["before"]["qubits"] = 99
    with pytest.raises(ValueError):
        q4.append_metrics(rec, path)
    assert not path.exists()


def test_a_repeated_id_and_a_foreign_file_are_rejected(tmp_path):
    path = tmp_path / "m.json"
    rec = _record()
    q4.append_metrics(rec, path)
    with pytest.raises(ValueError):
        q4.append_metrics(copy.deepcopy(rec), path)
    foreign = tmp_path / "x.json"
    foreign.write_text("[1]", encoding="utf-8")
    with pytest.raises(ValueError):
        q4.load_metrics(foreign)


def test_a_missing_file_has_no_records(tmp_path):
    assert q4.load_metrics(tmp_path / "nope.json") == []
