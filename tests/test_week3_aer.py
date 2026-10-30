"""Week 3 circuits on Qiskit Aer. These need Qiskit; the long ones are marked slow (run them with: python -m pytest -m slow -q)."""
import math

import pytest

pytest.importorskip("qiskit")
pytest.importorskip("qiskit_aer")

from src import q2_shor, q3_run, q4_metrics  # noqa: E402
from src.evidence import validate_record  # noqa: E402
from src.gatelist import GateList  # noqa: E402
from src.quantum_env import run_circuit  # noqa: E402


def test_aer_runs_a_circuit_with_measurement_reset_and_classical_control():
    """The feed-forward that iterative phase estimation needs: bit 1 must always equal bit 0."""
    gl = GateList(2, 2)
    gl.h(0)
    gl.measure(0, 0)
    gl.reset(0)
    gl.h(1)
    gl.cphase_if(0, 1, math.pi)
    gl.h(1)
    gl.measure(1, 1)
    counts = run_circuit(gl.to_qiskit(), 400, "week3_feed_forward")["counts"]
    assert set(counts) <= {"00", "11"} and sum(counts.values()) == 400 and len(counts) == 2


def test_the_gate_list_and_qiskit_agree_on_the_distribution_of_a_dynamic_circuit():
    gl = GateList(2, 2)
    gl.h(0)
    gl.cx(0, 1)
    gl.measure(0, 0)
    gl.measure(1, 1)
    exact = gl.outcome_distribution()
    counts = run_circuit(gl.to_qiskit(), 2000, "week3_bell")["counts"]
    assert {int(k, 2) for k in counts} == set(exact) and abs(counts["00"] / 2000 - exact[0]) < 0.06


def test_measure_qubits_at_the_end_are_numbered_by_position():
    gl = GateList(3)
    gl.x(2)
    counts = run_circuit(gl.to_qiskit(measure_qubits=[2, 0]), 50, "week3_measure_order")["counts"]
    assert counts == {"01": 50}                                    # qubit 2 -> bit 0 (=1), qubit 0 -> bit 1 (=0)


@pytest.mark.slow
def test_q2_shor_on_aer_finds_3_and_5():
    record, description = q2_shor.run_q2(15, 7, 256, 4)
    res = record["result"]
    assert validate_record(record) == [] and record["circuit"]["qubits"] == 11
    assert [i["factors"] for i in res["factors_found"]] == [[3, 5]] and res["factors_multiply_to_n"]
    assert res["chi_square_vs_theory"]["p_value"] > 0.001 and abs(res["success_rate"] - res["theory_success_rate"]) < 0.12
    assert "2n + 3" in description


@pytest.mark.slow
def test_q2_shor_time_round_gives_an_estimate():
    t = q2_shor.time_round(15)
    assert t["qubits"] == 11 and t["transpile_s"] > 0 and t["estimated_total_s"] > 0


@pytest.mark.slow
def test_q3_grover_on_aer_recovers_the_key_at_the_optimal_iterations():
    record, _ = q3_run.run_q3(0xA7, None, 256)
    res = record["result"]
    assert validate_record(record) == [] and res["recovered_the_secret"] and res["success_rate"] > 0.95
    assert record["circuit"]["qubits"] == 16


@pytest.mark.slow
def test_q3_grover_on_aer_matches_the_theory_for_a_middle_iteration_count():
    record, _ = q3_run.run_q3(0x3C, 5, 1024)
    res = record["result"]
    assert abs(res["success_rate"] - res["theory_success_rate"]) < 0.08 and (res["chi_square_vs_theory"]["p_value"] or 1) > 0.001


def test_q4_measures_the_n4_block():
    measured = q4_metrics.measure_block(15)
    rec = q4_metrics.make_record(measured)
    assert q4_metrics.validate_record(rec) == [] and measured["qubits"] == 11 and measured["cx_after"] > 0 and measured["depth_after"] > 0


@pytest.mark.slow
@pytest.mark.parametrize("n_mod", [21, 35])
def test_q4_measures_the_larger_blocks_and_they_grow(n_mod):
    small = q4_metrics.measure_block(15)
    big = q4_metrics.measure_block(n_mod)
    assert big["cx_after"] > small["cx_after"] and big["qubits"] == 2 * n_mod.bit_length() + 3
