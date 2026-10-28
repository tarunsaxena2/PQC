"""Tests for Q3: the toy cipher, the gate-built Grover circuit (numpy second method) and the runner (fake simulator)."""
import math
from unittest import mock

import numpy as np
import pytest

from src import q3_cipher as cipher
from src import q3_circuit as circuit
from src import q3_run
from src.evidence import load_runs, validate_record
from src.gatelist import GateList
from src.q12_harness import check_basis_map
from src.quantum_env import RUN_LABEL, derive_seed


# ----------------------------------------------------------------------------- the cipher (classical side)
def test_the_sbox_is_a_permutation():
    assert sorted(cipher.SBOX) == list(range(16))


def test_encrypt_is_a_permutation_of_the_blocks_for_every_key():
    for key in (0, 1, 0xA7, 0xFF):
        assert sorted(cipher.encrypt(key, p) for p in range(16)) == list(range(16))


def test_encrypt_known_vector():
    assert cipher.encrypt(0xA7, 0) == 10 and cipher.encrypt(0xA7, 3) == 12


@pytest.mark.parametrize("secret", [0x00, 0x3C, 0x5B, 0xA7, 0xFF])
def test_an_instance_has_the_secret_among_its_solutions_and_here_only_it(secret):
    inst = cipher.make_instance(secret)
    assert secret in inst["solutions"] and len(inst["solutions"]) == 1
    assert all(cipher.encrypt(secret, p) == c for p, c in inst["pairs"]) and len(inst["pairs"]) == 2


def test_a_key_outside_8_bits_is_rejected():
    with pytest.raises(ValueError):
        cipher.make_instance(256)


def test_theory_formulas():
    assert cipher.optimal_iterations(1) == 12 and cipher.theory_success(1, 0) == pytest.approx(1 / 256)
    assert cipher.theory_success(1, 12) > 0.9999 and cipher.theory_success(1, 24) < 0.1
    assert sum(cipher.theory_distribution([0xA7], 5).values()) == pytest.approx(1.0)


# ----------------------------------------------------------------------------- the circuit
def test_the_sbox_gates_reproduce_the_sbox_on_every_input():
    gl = GateList(4)
    for controls, target in circuit._SBOX_GATES:
        gl.mcx(list(controls), target)
    assert check_basis_map(gl.simulate, 4, lambda x: cipher.SBOX[x])["passed"]


def test_the_sbox_synthesis_works_for_any_permutation():
    rng = np.random.default_rng(2)
    for _ in range(5):
        table = [int(v) for v in rng.permutation(16)]
        gl = GateList(4)
        for controls, target in circuit.sbox_gates(table):
            gl.mcx(list(controls), target)
        assert check_basis_map(gl.simulate, 4, lambda x: table[x])["passed"]


def _oracle_check(secret, keys):
    inst = cipher.make_instance(secret)
    oracle = circuit.build_oracle(inst["pairs"])
    solutions = set(inst["solutions"])
    for key in keys:
        out = oracle.simulate(key)
        j = int(np.argmax(np.abs(out)))
        assert j == key, f"key {key}: the registers did not return to 0"
        assert out[j].real == pytest.approx(-1 if key in solutions else 1), f"key {key}: wrong phase"


def test_the_oracle_flips_the_phase_only_for_the_consistent_key():
    secret = 0xA7
    _oracle_check(secret, [secret] + [0, 1, 2, 3, 0x7A, 0xA6, 0xA8, 0xFF, 0x10, 0x55])


@pytest.mark.slow
def test_the_oracle_is_right_for_all_256_keys():
    _oracle_check(0xA7, range(256))


def test_the_oracle_needs_exactly_two_pairs():
    with pytest.raises(ValueError):
        circuit.build_oracle([[0, 1]])


@pytest.mark.parametrize("iterations", [0, 1, 2, 3])
def test_grover_success_matches_the_theory_and_the_helper_registers_stay_clean(iterations):
    inst = cipher.make_instance(0xA7)
    probs = np.abs(circuit.build_grover(inst["pairs"], iterations).simulate(0)) ** 2
    success = sum(probs[k] for k in inst["solutions"])
    assert success == pytest.approx(cipher.theory_success(1, iterations), abs=1e-9)
    assert probs[256:].sum() < 1e-12


@pytest.mark.slow
def test_grover_reaches_almost_certainty_at_the_optimal_iteration_count():
    inst = cipher.make_instance(0xA7)
    probs = np.abs(circuit.build_grover(inst["pairs"], 12).simulate(0)) ** 2
    assert probs[0xA7] > 0.9999 and probs[256:].sum() < 1e-12


@pytest.mark.slow
def test_change_the_question_changes_the_answer_with_no_code_change():
    top = {}
    for secret in (0xA7, 0x3C):
        probs = np.abs(circuit.build_grover(cipher.make_instance(secret)["pairs"], 12).simulate(0)) ** 2
        top[secret] = int(np.argmax(probs[:256]))
    assert top == {0xA7: 0xA7, 0x3C: 0x3C}


def test_the_register_count_and_gate_counts():
    gl = circuit.build_grover(cipher.make_instance(0xA7)["pairs"], 2)
    assert gl.n == 16 and circuit.TOTAL_QUBITS == 16 and set(gl.count_ops()) <= {"h", "x", "cx", "p", "cp", "mcp"}
    assert len(circuit.build_grover(cipher.make_instance(0xA7)["pairs"], 4)) > len(gl)


def test_negative_iterations_are_rejected():
    with pytest.raises(ValueError):
        circuit.build_grover(cipher.make_instance(0xA7)["pairs"], -1)


# ----------------------------------------------------------------------------- the runner, with a fake simulator
def _fake_run_factory():
    state = {}

    def fake_run(circuit_obj, shots, label, memory=False, master_seed=1):
        theory = cipher.theory_distribution(state["solutions"], state["iterations"])
        rng = np.random.default_rng(derive_seed(label))
        keys = list(theory)
        draws = rng.multinomial(shots, np.array([theory[k] for k in keys]))
        return {"counts": {format(k, "08b"): int(n) for k, n in zip(keys, draws) if n}, "shots": shots, "seed": 5,
                "seed_simulator": 5, "seed_transpiler": 5, "run_time_seconds": 0.2, "seed_label": label,
                "backend": "AerSimulator", "label": RUN_LABEL,
                "versions": {"python": "3.12", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}}
    return state, fake_run


def _run(secret, iterations, shots=1024):
    state, fake_run = _fake_run_factory()
    inst = cipher.make_instance(secret)
    state.update(solutions=inst["solutions"], iterations=iterations)
    fake_circuit = mock.Mock()
    fake_circuit.depth.return_value = 10
    with mock.patch.object(q3_run, "run_circuit", side_effect=fake_run), \
            mock.patch("src.gatelist.GateList.to_qiskit", return_value=fake_circuit):
        return q3_run.run_q3(secret, iterations, shots)


def test_run_q3_builds_a_valid_labelled_record():
    record, description = _run(0xA7, 12)
    assert validate_record(record) == [] and record["label"] == "Aer simulator, toy size"
    assert record["problem"]["pairs"] == cipher.make_instance(0xA7)["pairs"] and record["problem"]["iterations"] == 12
    assert "oracle" in description and "16 qubits" in description


def test_run_q3_recovers_the_secret_at_the_optimal_iterations():
    res = _run(0xA7, 12)[0]["result"]
    assert res["recovered_the_secret"] and res["most_common_key"] == 0xA7 and res["success_rate"] > 0.99
    assert res["optimal_iterations"] == 12 and res["solutions"] == [0xA7]


def test_run_q3_change_the_question():
    a, b = _run(0xA7, 12)[0]["result"], _run(0x3C, 12)[0]["result"]
    assert (a["most_common_key"], b["most_common_key"]) == (0xA7, 0x3C)


@pytest.mark.parametrize("iterations", [0, 2, 6])
def test_run_q3_counts_fit_the_theory(iterations):
    res = _run(0xA7, iterations)[0]["result"]
    p = res["chi_square_vs_theory"]["p_value"]
    assert (p is None or p > 0.001) and abs(res["success_rate"] - res["theory_success_rate"]) < 0.06


def test_save_run_writes_the_description_and_the_record(tmp_path):
    record, description = _run(0xA7, 3)
    q3_run.save_run(record, description, tmp_path / "runs.json", root=tmp_path)
    assert (tmp_path / record["circuit_diagram"]).is_file() and [r["id"] for r in load_runs(tmp_path / "runs.json")] == [record["id"]]


def test_an_invalid_record_writes_nothing(tmp_path):
    record, description = _run(0xA7, 3)
    record["backend"] = "ibm_hardware"
    with pytest.raises(ValueError):
        q3_run.save_run(record, description, tmp_path / "runs.json", root=tmp_path)
    assert list(tmp_path.iterdir()) == []
