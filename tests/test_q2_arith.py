"""Tests for src/q2_arith.py: every block is checked against plain arithmetic with the Q12 harness.
The simulator is the numpy one of gatelist.py (a second method; the Qiskit check is in test_q2_qiskit.py)."""
import math

import pytest

from src.gatelist import GateList
from src.q12_harness import check_basis_map, pack
from src.q2_arith import (add_const, cmult_add, controlled_mult_inplace, iqft, modexp_circuit, modexp_layout,
                          modular_add_const, phi_add, qft)


def _check(gl, expected, inputs=None, **kwargs):
    return check_basis_map(gl.simulate, gl.n, expected, inputs, **kwargs)


# ----------------------------------------------------------------------------- QFT adder
@pytest.mark.parametrize("m", [3, 4, 5])
def test_qft_adder_adds_every_constant_to_every_value(m):
    for a in range(2 ** m):
        gl = GateList(m)
        add_const(gl, list(range(m)), a)
        report = _check(gl, lambda b: (b + a) % 2 ** m)
        assert report["passed"], (m, a, report["failures"][:2])


def test_qft_then_iqft_is_the_identity():
    gl = GateList(4)
    qft(gl, [0, 1, 2, 3])
    iqft(gl, [0, 1, 2, 3])
    assert _check(gl, lambda b: b)["passed"]


def test_phi_add_with_sign_minus_subtracts():
    gl = GateList(4)
    qft(gl, [0, 1, 2, 3])
    phi_add(gl, [0, 1, 2, 3], 5, (), -1)
    iqft(gl, [0, 1, 2, 3])
    assert _check(gl, lambda b: (b - 5) % 16)["passed"]


def test_controlled_qft_adder_adds_only_when_the_control_is_set():
    gl = GateList(5)                                              # qubit 0 control, 1..4 register
    b = [1, 2, 3, 4]
    qft(gl, b)
    phi_add(gl, b, 9, (0,))
    iqft(gl, b)
    assert _check(gl, lambda i: i if not i & 1 else 1 | ((((i >> 1) + 9) % 16) << 1))["passed"]


# ----------------------------------------------------------------------------- modular adder
def _modadd_circuit(a, n_mod):
    n = n_mod.bit_length()
    b = list(range(2, 3 + n))                                     # controls: qubits 0 and 1; flag after b
    gl = GateList(3 + n + 1)
    modular_add_const(gl, (0, 1), b, 3 + n, a, n_mod)
    return gl, n


@pytest.mark.parametrize("n_mod,constants", [(15, range(15)), (21, (0, 1, 7, 13, 20)), (13, (0, 5, 12))])
def test_modular_adder_matches_arithmetic(n_mod, constants):
    for a in constants:
        gl, n = _modadd_circuit(a, n_mod)
        inputs = [pack((c, 2), (b, n + 1)) for c in range(4) for b in range(n_mod)]
        expected = lambda i: (i & 3) | (((((i >> 2) + a) % n_mod) if (i & 3) == 3 else (i >> 2)) << 2)
        report = _check(gl, expected, inputs, ancilla_mask=1 << (n + 2))
        assert report["passed"], (n_mod, a, report["failures"][:2])


def test_modular_adder_returns_the_flag_to_zero():
    gl, n = _modadd_circuit(11, 15)
    flag_bit = 1 << (n + 2)
    for c in (0, 3):
        for b in range(15):
            final = gl.simulate(c | (b << 2)).argmax()
            assert final & flag_bit == 0


def test_modular_adder_rejects_bad_constants_and_sizes():
    gl = GateList(8)
    with pytest.raises(ValueError):
        modular_add_const(gl, (0, 1), [2, 3, 4, 5, 6], 7, 15, 15)         # a must be below N
    with pytest.raises(ValueError):
        modular_add_const(gl, (0, 1), [2, 3, 4], 7, 3, 15)                # 15 does not fit 2 + 1 bits


# ----------------------------------------------------------------------------- multiplier
def _cmult_layout(n):
    return 0, list(range(1, 1 + n)), list(range(1 + n, 2 + 2 * n)), 2 + 2 * n, 3 + 2 * n      # control, x, b, flag, total


@pytest.mark.parametrize("n_mod,a,xs,bs", [(15, 7, range(15), (0, 4, 14)), (15, 11, (0, 1, 9, 14), (0, 8)),
                                            (21, 2, (0, 1, 5, 20), (0, 20))])
def test_controlled_multiply_add_matches_arithmetic(n_mod, a, xs, bs):
    n = n_mod.bit_length()
    control, x, b, flag, total = _cmult_layout(n)
    gl = GateList(total)
    cmult_add(gl, control, x, b, flag, a, n_mod)
    inputs = [pack((c, 1), (xv, n), (bv, n + 1)) for c in (0, 1) for xv in xs for bv in bs]
    expected = lambda i: (i & 1) | (((i >> 1) & (2 ** n - 1)) << 1) | (
        ((((i >> (1 + n)) + a * ((i >> 1) & (2 ** n - 1))) % n_mod) if i & 1 else (i >> (1 + n))) << (1 + n))
    report = _check(gl, expected, inputs, ancilla_mask=1 << (2 + 2 * n))
    assert report["passed"], report["failures"][:2]


@pytest.mark.parametrize("n_mod,a,xs", [(15, 7, range(15)), (15, 2, range(15)), (15, 14, (0, 1, 7, 14)), (21, 5, (0, 1, 4, 20))])
def test_controlled_in_place_multiplier_matches_arithmetic_and_cleans_up(n_mod, a, xs):
    n = n_mod.bit_length()
    control, x, b, flag, total = _cmult_layout(n)
    gl = GateList(total)
    controlled_mult_inplace(gl, control, x, b, flag, a, n_mod)
    inputs = [pack((c, 1), (xv, n)) for c in (0, 1) for xv in xs]           # helper qubits start at 0
    expected = lambda i: (i & 1) | (((((i >> 1) * a) % n_mod) if i & 1 else (i >> 1)) << 1)
    report = _check(gl, expected, inputs, ancilla_mask=~((1 << (1 + n)) - 1) & (2 ** total - 1))
    assert report["passed"], report["failures"][:2]


def test_an_a_that_is_not_invertible_is_rejected():
    control, x, b, flag, total = _cmult_layout(4)
    with pytest.raises(ValueError):
        controlled_mult_inplace(GateList(total), control, x, b, flag, 5, 15)


# ----------------------------------------------------------------------------- exponentiation
def _modexp_expected(a, n_mod, n_exp):
    return lambda e: e | (pow(a, e, n_mod) << n_exp)


@pytest.mark.parametrize("a,n_mod,n_exp", [(7, 15, 3), (11, 15, 3), (2, 15, 3), (13, 15, 2)])
def test_modular_exponentiation_matches_pow(a, n_mod, n_exp):
    gl, layout = modexp_circuit(a, n_mod, n_exp)
    report = _check(gl, _modexp_expected(a, n_mod, n_exp), range(2 ** n_exp))
    assert report["passed"] and layout.total == gl.n, report["failures"][:2]


@pytest.mark.slow
@pytest.mark.parametrize("a,n_mod,n_exp", [(7, 15, 4), (2, 15, 4), (2, 21, 2)])
def test_modular_exponentiation_full_exponent_register(a, n_mod, n_exp):
    gl, _ = modexp_circuit(a, n_mod, n_exp)
    assert _check(gl, _modexp_expected(a, n_mod, n_exp), range(2 ** n_exp))["passed"]


def test_change_the_question_changes_the_answer_with_no_code_change():
    outputs = set()
    for a, n_mod in ((7, 15), (2, 15), (2, 21)):
        gl, layout = modexp_circuit(a, n_mod, 2)
        final = int(gl.simulate(0b10).argmax())
        outputs.add((a, n_mod, (final >> 2) & (2 ** layout.n - 1)))
    assert outputs == {(7, 15, pow(7, 2, 15)), (2, 15, pow(2, 2, 15)), (2, 21, pow(2, 2, 21))}


def test_with_one_exponent_qubit_the_register_count_is_2n_plus_3():
    for n_mod in (15, 21, 35):
        n = n_mod.bit_length()
        assert modexp_layout(n_mod, 1).total == 2 * n + 3                  # Beauregard's count


def test_modexp_rejects_a_not_invertible():
    with pytest.raises(ValueError):
        modexp_circuit(5, 15, 2)


def test_gate_counts_grow_with_the_modulus():
    small, _ = modexp_circuit(2, 15, 2)
    big, _ = modexp_circuit(2, 21, 2)
    assert len(big) > len(small) and set(small.count_ops()) <= {"h", "x", "cx", "cswap", "p", "cp", "mcp"}
