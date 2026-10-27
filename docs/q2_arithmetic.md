# Q2: gate-level modular arithmetic (Week 2 part)

Code: `src/q2_arith.py` (builders), `src/gatelist.py` (gate list, numpy simulator, Qiskit converter).
Tests: `tests/test_q2_arith.py` (numpy), `tests/test_q2_qiskit.py` (Qiskit cross-check), `tests/test_gatelist.py`.

## What is built

Beauregard's circuit (2003), made of H, X, CX, SWAP, CSWAP and controlled-phase gates only. Nothing is looked up.

| Block | Does | Function |
|---|---|---|
| QFT, inverse QFT | quantum Fourier transform without the final swaps | `qft`, `iqft` |
| QFT adder | b -> (b + a) mod 2^m, a a constant (Draper) | `add_const`, `phi_add` |
| Modular adder | b -> (b + a) mod N, optionally controlled by 2 qubits | `modular_add_const` |
| Controlled multiply-add | b -> (b + a x) mod N | `cmult_add` |
| Controlled in-place multiplier | x -> (a x) mod N, helper qubits back to 0 | `controlled_mult_inplace` |
| Modular exponentiation | exponent e, x = 1: x -> a^e mod N | `modexp_circuit` |

Classical code only chooses the constants the algorithm is given: a * 2^i mod N, a^(2^k) mod N and the inverse of a mod N. The period and the factors are never computed here. With one exponent qubit the register count is 2n + 3 (Beauregard's count); `modexp_layout(N, 1).total` is checked against that in the tests.

## How it was checked

- Every block is run on chosen basis inputs and compared with plain Python arithmetic (rule 9, Q12 harness). The modular adder is checked for every constant and every input at N = 15 (900 cases), and for several constants at N = 21 and N = 13.
- Helper qubits (flag, accumulator) must return to 0; the harness reports it separately if they do not.
- Two simulation methods: the numpy simulator of `gatelist.py`, and Qiskit's statevector. Their states must agree (`test_q2_qiskit.py`).
- Change the question: the same code runs for N = 15 and N = 21 and for different a (`test_change_the_question_...`).
- The static guard (`tests/test_static_guard.py`) scans the builders for order-finding, factoring and period-search shortcuts.
- Deliberate errors were tried and each was caught: no add-back of N, uncomputing with a instead of a^-1, using a^k instead of a^(2^k).

## Sizes (measured on this code)

| Circuit | Qubits | Gates |
|---|---|---|
| Modular adder, N = 15 | 8 (2 controls, 5 for b, 1 flag) | 116 |
| Controlled in-place multiplier, N = 15 | 11 | 770 |
| Controlled in-place multiplier, N = 21 | 13 | 1257 |
| Modular exponentiation, a = 7, N = 15, 4 exponent qubits | 14 | 2991 |

## Limits and what is not done yet

- Simulation only, toy size. Gate counts here are for the circuits as built, before any transpilation; Q4 measures the transpiled counts.
- Not done: the register-plus-register QFT adder (only the constant adder is built, which is the one Beauregard's circuit needs), the iterative phase estimation with one control qubit and mid-circuit measurement, and Shor's algorithm at gate level for N = 15, 21 and 35. Those are Week 3.
- Simulation time grows quickly: a full exponent register for N = 21 needs 17 qubits. Time one iteration before committing (plan v3).

## Shor at gate level (Week 3, Day 1)

`src/q2_circuit.py` builds the order-finding circuit from `modexp_circuit()` (Beauregard): H on the exponent register, gate-level modular exponentiation, inverse QFT, measurement. No matrix oracle. `src/q2_shor.py` runs it on Aer and writes an evidence record (`experiment: q2_shor`).

    python -m src.q2_shor --n 15        (a = 7, 4 counting qubits, 14 qubits in total)

Measured on qiskit 2.6.1, qiskit-aer 0.18.0 (Aer simulator, toy size): factors 3 and 5 found from the counts only; success rate within the chi-square range of theory (0.5). N = 21 is Day 2: check the run time first (it needs more qubits). The builder is scanned by the static guard. Cross-review by Vaibhav is still needed.
