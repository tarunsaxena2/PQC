"""Tests for src/evidence.py (no quantum library needed)."""
import copy
import json

import pytest

from src.evidence import append_record, load_runs, make_record, validate_record
from src.quantum_env import RUN_LABEL

RUN = {"counts": {"00": 520, "11": 480}, "shots": 1000, "seed": 123, "seed_label": "t", "backend": "AerSimulator",
       "label": RUN_LABEL, "versions": {"python": "3.12.0", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}}


def _rec(experiment="unit_test"):
    return make_record(experiment, {"kind": "test"}, copy.deepcopy(RUN), {"qubits": 2}, {"ok": True})


def test_record_does_not_share_data_with_the_run():
    run = copy.deepcopy(RUN)
    circuit_info, result = {"qubits": 2}, {"ok": True}
    rec = make_record("unit_test", {"kind": "test"}, run, circuit_info, result)
    del rec["versions"]["qiskit_aer"]
    rec["counts"]["00"] = 0
    rec["circuit"]["qubits"] = 99
    rec["result"]["ok"] = False
    assert run["versions"]["qiskit_aer"] == "0.18.0" and run["counts"]["00"] == 520
    assert circuit_info["qubits"] == 2 and result["ok"] is True


def test_made_record_is_valid_and_has_all_facts():
    rec = _rec()
    assert validate_record(rec) == []
    assert rec["label"] == "Aer simulator, toy size" and rec["backend"] == "AerSimulator"
    assert rec["seed"] == 123 and rec["versions"]["qiskit"] == "2.6.1" and "commit" in rec["code"]


def test_record_is_json_serialisable():
    json.dumps(_rec())


def test_wrong_label_is_invalid():
    rec = _rec()
    rec["label"] = "real hardware"
    assert any("label" in p for p in validate_record(rec))


def test_counts_must_add_up_to_shots():
    rec = _rec()
    rec["counts"]["00"] += 1
    assert "counts do not add up to shots" in validate_record(rec)


def test_missing_version_is_invalid():
    rec = _rec()
    del rec["versions"]["qiskit_aer"]
    assert any("qiskit_aer" in p for p in validate_record(rec))


def test_missing_key_is_reported():
    rec = _rec()
    del rec["seed"]
    assert "missing key: seed" in validate_record(rec)


def test_append_creates_then_extends_the_file(tmp_path):
    path = tmp_path / "sub" / "quantum_runs.json"
    append_record(_rec("one"), path)
    append_record(_rec("two"), path)
    runs = load_runs(path)
    assert [r["experiment"] for r in runs] == ["one", "two"]
    assert json.loads(path.read_text(encoding="utf-8"))["schema_version"] == 1


def test_invalid_record_is_not_written(tmp_path):
    path = tmp_path / "quantum_runs.json"
    append_record(_rec("good"), path)
    before = path.read_text(encoding="utf-8")
    bad = copy.deepcopy(_rec("bad"))
    bad["label"] = "x"
    with pytest.raises(ValueError):
        append_record(bad, path)
    assert path.read_text(encoding="utf-8") == before
    assert [p.name for p in tmp_path.iterdir()] == ["quantum_runs.json"]     # no temp file left behind


def test_duplicate_id_is_rejected(tmp_path):
    path = tmp_path / "quantum_runs.json"
    rec = _rec()
    append_record(rec, path)
    with pytest.raises(ValueError):
        append_record(rec, path)


def test_load_runs_of_missing_file_is_empty(tmp_path):
    assert load_runs(tmp_path / "nope.json") == []


def test_load_runs_rejects_a_foreign_file(tmp_path):
    path = tmp_path / "x.json"
    path.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_runs(path)
