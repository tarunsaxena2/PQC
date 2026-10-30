"""Tests for src/gatelist.py: gates, inverse, and the numpy simulator (second simulation method)."""
import math

import numpy as np
import pytest

from src.gatelist import GateList


def _probs(gl, index):
    return np.abs(gl.simulate(index)) ** 2


def test_x_cx_swap_cswap_move_basis_states():
    gl = GateList(3)
    gl.x(0)
    assert _probs(gl, 0b000).argmax() == 0b001
    gl = GateList(3)
    gl.cx(0, 2)
    assert _probs(gl, 0b001).argmax() == 0b101 and _probs(gl, 0b000).argmax() == 0b000
    gl = GateList(3)
    gl.swap(0, 2)
    assert _probs(gl, 0b001).argmax() == 0b100 and _probs(gl, 0b101).argmax() == 0b101
    gl = GateList(3)
    gl.cswap(2, 0, 1)
    assert _probs(gl, 0b101).argmax() == 0b110 and _probs(gl, 0b001).argmax() == 0b001


def test_hadamard_twice_is_the_identity_and_once_is_uniform():
    gl = GateList(2)
    gl.h(1)
    assert np.allclose(_probs(gl, 0), [0.5, 0, 0.5, 0])
    gl.h(1)
    assert np.allclose(_probs(gl, 0), [1, 0, 0, 0])


def test_phase_gates_need_all_their_controls():
    gl = GateList(3)
    gl.mcp((0, 1), 2, math.pi)
    assert gl.simulate(0b111)[0b111] == pytest.approx(-1) and gl.simulate(0b011)[0b011] == pytest.approx(1)
    gl = GateList(2)
    gl.cp(0, 1, math.pi / 2)
    assert gl.simulate(0b11)[0b11] == pytest.approx(1j) and gl.simulate(0b01)[0b01] == pytest.approx(1)
    gl = GateList(1)
    gl.p(0, math.pi)
    assert gl.simulate(1)[1] == pytest.approx(-1)


def test_phase_helper_picks_the_gate_by_the_number_of_controls():
    gl = GateList(4)
    gl.phase((), 0, 0.1)
    gl.phase((1,), 0, 0.1)
    gl.phase((1, 2), 0, 0.1)
    assert [op[0] for op in gl.ops] == ["p", "cp", "mcp"]


def test_inverse_undoes_the_circuit_on_every_input():
    gl = GateList(4)
    gl.h(0)
    gl.cp(0, 1, 0.7)
    gl.mcp((0, 1), 2, 1.3)
    gl.cx(2, 3)
    gl.swap(0, 3)
    gl.cswap(1, 2, 3)
    gl.x(1)
    both = GateList(4)
    both.extend(gl)
    both.extend(gl.inverse())
    for index in range(16):
        assert np.allclose(both.simulate(index), np.eye(16)[index])


def test_count_ops_and_length():
    gl = GateList(2)
    gl.h(0)
    gl.h(1)
    gl.cx(0, 1)
    assert gl.count_ops() == {"h": 2, "cx": 1} and len(gl) == 3


def test_bad_qubits_are_rejected():
    gl = GateList(2)
    with pytest.raises(ValueError):
        gl.x(2)
    with pytest.raises(ValueError):
        gl.cx(0, 0)
    with pytest.raises(ValueError):
        gl.simulate(4)
    with pytest.raises(ValueError):
        gl.extend(GateList(3))


def test_simulation_keeps_the_state_normalised():
    gl = GateList(5)
    for q in range(5):
        gl.h(q)
    gl.mcp((0, 1, 2), 4, 0.4)
    assert abs(np.linalg.norm(gl.simulate(3)) - 1) < 1e-12


# ----------------------------------------------------------------------------- mcx and the dynamic operations
def test_mcx_flips_the_target_only_when_all_controls_are_one():
    gl = GateList(4)
    gl.mcx((0, 1, 2), 3)
    for index in range(16):
        expected = index ^ 0b1000 if index & 0b0111 == 0b0111 else index
        assert _probs(gl, index).argmax() == expected and _probs(gl, index).max() == pytest.approx(1.0)


def test_mcx_with_one_or_no_control_is_cx_or_x():
    gl = GateList(2)
    gl.mcx((), 0)
    gl.mcx((0,), 1)
    assert [op[0] for op in gl.ops] == ["x", "cx"] and _probs(gl, 0).argmax() == 0b11


def test_measuring_a_plus_state_gives_a_fair_coin():
    gl = GateList(1, 1)
    gl.h(0)
    gl.measure(0, 0)
    assert gl.outcome_distribution() == {0: pytest.approx(0.5), 1: pytest.approx(0.5)}


def test_reset_returns_the_qubit_to_zero_and_keeps_the_classical_bit():
    gl = GateList(1, 2)
    gl.x(0)
    gl.measure(0, 0)
    gl.reset(0)
    gl.measure(0, 1)
    assert gl.outcome_distribution() == {0b01: pytest.approx(1.0)}


def test_classical_feed_forward_correlates_the_second_qubit_with_the_first():
    gl = GateList(2, 2)
    gl.h(0)
    gl.measure(0, 0)
    gl.h(1)
    gl.cphase_if(0, 1, math.pi)
    gl.h(1)
    gl.measure(1, 1)
    dist = gl.outcome_distribution()
    assert dist.get(0b00, 0) == pytest.approx(0.5) and dist.get(0b11, 0) == pytest.approx(0.5) and dist.get(0b01, 0) + dist.get(0b10, 0) < 1e-12


def test_the_distribution_of_an_entangled_pair_is_exact():
    gl = GateList(2, 2)
    gl.h(0)
    gl.cx(0, 1)
    gl.measure(0, 0)
    gl.measure(1, 1)
    assert gl.outcome_distribution() == {0b00: pytest.approx(0.5), 0b11: pytest.approx(0.5)}


def test_dynamic_circuits_cannot_be_inverted_or_simulated_as_one_state():
    gl = GateList(1, 1)
    gl.h(0)
    gl.measure(0, 0)
    assert gl.is_dynamic
    with pytest.raises(ValueError):
        gl.inverse()
    with pytest.raises(ValueError):
        gl.simulate(0)


def test_classical_bits_must_exist():
    gl = GateList(1, 1)
    with pytest.raises(ValueError):
        gl.measure(0, 1)
    with pytest.raises(ValueError):
        gl.cphase_if(2, 0, 0.1)
