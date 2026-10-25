"""Fast tests for the quantum environment policy (Q13). Uses only a 2-qubit circuit."""
import re
from pathlib import Path

from qiskit import QuantumCircuit

from src.quantum_env import MASTER_SEED, RUN_LABEL, derive_seed, run_circuit, versions

ROOT = Path(__file__).resolve().parents[1]


def _bell():
    qc = QuantumCircuit(2, 2)
    qc.h(0)
    qc.cx(0, 1)
    qc.measure([0, 1], [0, 1])
    return qc


def test_derive_seed_is_stable_and_in_range():
    assert derive_seed("q1_n15") == derive_seed("q1_n15")
    assert 0 <= derive_seed("q1_n15") <= 0x7FFFFFFF


def test_different_labels_give_different_seeds():
    assert derive_seed("q1_n15") != derive_seed("q1_n21")


def test_master_seed_changes_derived_seed():
    assert derive_seed("q1_n15", MASTER_SEED) != derive_seed("q1_n15", MASTER_SEED + 1)


def test_same_label_gives_identical_counts():
    a = run_circuit(_bell(), 500, "env_test_bell")
    b = run_circuit(_bell(), 500, "env_test_bell")
    assert a["counts"] == b["counts"]
    assert a["seed"] == b["seed"]


def test_record_has_label_versions_and_only_bell_outcomes():
    rec = run_circuit(_bell(), 500, "env_test_bell")
    assert rec["label"] == RUN_LABEL
    assert rec["backend"] == "AerSimulator"
    assert set(rec["versions"]) == {"python", "qiskit", "qiskit_aer"}
    assert set(rec["counts"]) <= {"00", "11"}
    assert sum(rec["counts"].values()) == 500


def test_memory_option_returns_one_bitstring_per_shot():
    rec = run_circuit(_bell(), 50, "env_test_bell_mem", memory=True)
    assert len(rec["memory"]) == 50


def test_installed_versions_match_the_pins_in_requirements():
    """If requirements.txt pins qiskit or qiskit-aer with ==, the installed version must be the same."""
    installed = versions()
    text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    pins = dict(re.findall(r"^(qiskit(?:-aer)?)==([0-9][^\s#]*)", text, flags=re.M))
    assert "qiskit" in pins and "qiskit-aer" in pins, "pin qiskit and qiskit-aer with == in requirements.txt"
    assert installed["qiskit"] == pins["qiskit"]
    assert installed["qiskit_aer"] == pins["qiskit-aer"]


def test_record_has_both_seeds_and_a_run_time():
    rec = run_circuit(_bell(), 100, "env_test_bell")
    assert rec["seed_simulator"] == rec["seed_transpiler"] == rec["seed"]
    assert isinstance(rec["run_time_seconds"], float) and rec["run_time_seconds"] >= 0
