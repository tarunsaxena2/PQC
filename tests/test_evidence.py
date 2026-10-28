"""Tests for src/evidence.py (no quantum library needed)."""
import copy
import json
import shutil
import subprocess

import pytest

from src.evidence import append_record, code_version, load_runs, make_record, validate_record
from src.quantum_env import RUN_LABEL

RUN = {"counts": {"00": 520, "11": 480}, "shots": 1000, "seed": 123, "seed_simulator": 123, "seed_transpiler": 123,
       "run_time_seconds": 0.5, "seed_label": "t", "backend": "AerSimulator", "label": RUN_LABEL,
       "versions": {"python": "3.12.0", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}}
DIAGRAM = "data/quantum_diagrams/unit_test.txt"


def _rec(experiment="unit_test"):
    return make_record(experiment, {"kind": "test"}, copy.deepcopy(RUN), {"qubits": 2}, {"ok": True}, DIAGRAM)


def test_record_does_not_share_data_with_the_run():
    run = copy.deepcopy(RUN)
    circuit_info, result = {"qubits": 2}, {"ok": True}
    rec = make_record("unit_test", {"kind": "test"}, run, circuit_info, result, DIAGRAM)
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
    assert rec["seed_simulator"] == 123 and rec["seed_transpiler"] == 123 and rec["run_time_seconds"] == 0.5
    assert rec["circuit_diagram"] == DIAGRAM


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


def test_both_seeds_the_run_time_and_the_diagram_are_required():
    for key in ("seed_simulator", "seed_transpiler", "run_time_seconds", "circuit_diagram"):
        rec = _rec()
        del rec[key]
        assert f"missing key: {key}" in validate_record(rec)


def test_bad_seed_run_time_and_diagram_values_are_invalid():
    rec = _rec()
    rec["seed_transpiler"] = "7"
    rec["run_time_seconds"] = -1
    rec["circuit_diagram"] = ""
    problems = " ".join(validate_record(rec))
    assert "seed_transpiler" in problems and "run_time_seconds" in problems and "circuit_diagram" in problems


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_code_version_ignores_evidence_files_but_sees_code_changes(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args], cwd=tmp_path,
                       check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "code.py").write_text("x = 1\n", encoding="utf-8")
    git("add", "code.py")
    git("commit", "-q", "-m", "first")
    assert code_version(tmp_path)["dirty"] is False
    (tmp_path / "data" / "quantum_diagrams").mkdir(parents=True)
    (tmp_path / "data" / "quantum_runs.json").write_text("{}", encoding="utf-8")
    (tmp_path / "data" / "quantum_diagrams" / "d.txt").write_text("diagram", encoding="utf-8")
    assert code_version(tmp_path)["dirty"] is False             # evidence files do not count
    (tmp_path / "code.py").write_text("x = 2\n", encoding="utf-8")
    assert code_version(tmp_path)["dirty"] is True              # a changed code file does
    (tmp_path / "other.py").write_text("y = 1\n", encoding="utf-8")
    git("checkout", "--", "code.py")
    assert code_version(tmp_path)["dirty"] is True              # a new untracked code file does too


def test_code_version_outside_a_repository_is_unknown(tmp_path):
    assert code_version(tmp_path) == {"commit": "unknown", "dirty": None}


def test_the_id_names_the_experiment_the_second_and_a_hash_of_the_question():
    a = make_record("unit_test", {"kind": "test", "n": 1}, copy.deepcopy(RUN), {"qubits": 2}, {"ok": True}, DIAGRAM)
    b = make_record("unit_test", {"kind": "test", "n": 2}, copy.deepcopy(RUN), {"qubits": 2}, {"ok": True}, DIAGRAM)
    assert a["id"].startswith("unit_test-") and len(a["id"].split("-")[-1]) == 6
    from datetime import datetime, timezone
    now = datetime(2026, 10, 25, 12, 0, 0, tzinfo=timezone.utc)
    same_second = [make_record("unit_test", {"n": n}, copy.deepcopy(RUN), {}, {}, DIAGRAM, now=now)["id"] for n in (1, 2)]
    assert same_second[0] != same_second[1]
    again = make_record("unit_test", {"n": 1}, copy.deepcopy(RUN), {}, {}, DIAGRAM, now=now)["id"]
    assert again == make_record("unit_test", {"n": 1}, copy.deepcopy(RUN), {}, {}, DIAGRAM, now=now)["id"]
