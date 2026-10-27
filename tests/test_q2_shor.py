"""Tests for src/q2_circuit.py and src/q2_shor.py: Shor with gate-level modular arithmetic (Week 3, Day 1)."""
import pytest

from src.evidence import validate_record
from src.q2_circuit import build_shor_gate_circuit, total_qubits
from src.q2_shor import run_q2, save_run
from src.shor_core import classical_order, theory_success_rate


def test_circuit_has_no_matrix_oracle_and_the_expected_width():
    circuit = build_shor_gate_circuit(7, 15, 4)
    assert circuit.num_qubits == total_qubits(15, 4) == 14      # n_count + 2n + 2
    assert circuit.num_clbits == 4
    assert "unitary" not in circuit.count_ops()                 # gate level, not a matrix from pow()


def test_circuit_rejects_bad_a():
    for a in (1, 15, 3, 5):                                     # out of range, or not invertible mod 15
        with pytest.raises(ValueError):
            build_shor_gate_circuit(a, 15, 4)


@pytest.fixture(scope="module")
def run15():
    return run_q2(15, 7, shots=1024)


def test_n15_finds_3_and_5_from_counts_only(run15):
    record, _ = run15
    res = record["result"]
    assert res["true_period"] == classical_order(7, 15) == 4
    assert res["factors_multiply_to_n"] and [f["factors"] for f in res["factors_found"]] == [[3, 5]]
    assert abs(res["success_rate"] - theory_success_rate(7, 15, 4)) < 0.06


def test_n15_counts_match_theory(run15):
    chi = run15[0]["result"]["chi_square_vs_theory"]
    assert chi["impossible_outcome_shots"] == 0 and chi["p_value"] > 0.01


def test_record_is_valid_and_labelled_gate_level(run15):
    record, diagram = run15
    assert validate_record(record) == []
    assert record["experiment"] == "q2_shor" and record["label"] == "Aer simulator, toy size"
    assert "gate-level" in record["circuit"]["construction"] and diagram


def test_the_same_code_runs_for_another_question():
    """Change-the-question: another base on the same N gives that base's period and factors (no code change)."""
    record, _ = run_q2(15, 2, shots=512)
    assert record["result"]["true_period"] == 4
    assert record["result"]["factors_multiply_to_n"]


def test_save_run_writes_the_diagram_and_the_record(run15, tmp_path):
    record, diagram = run15
    runs = tmp_path / "quantum_runs.json"
    save_run(record, diagram, runs, root=tmp_path)
    assert (tmp_path / record["circuit_diagram"]).is_file() and runs.is_file()
