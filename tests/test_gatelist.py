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
