# Quantum Lab, Week 3: Q2 Shor, Q3 Grover, Q4 metrics, evidence gate

Every quantum result here is **Aer simulator, toy size**. Circuit-metric numbers (Q4) are compiled-circuit counts, not simulations.

## What is built

| Item | Code | What it is |
|---|---|---|
| Q2 Shor at gate level | `src/q2_circuit.py` (builder), `src/q2_shor.py` (run, record) | Beauregard's arithmetic (`src/q2_arith.py`) in an iterative phase estimation: one control qubit used again and again, mid-circuit measurement, reset, classical feed-forward. 2n + 3 qubits |
| Q3 Grover on a toy cipher | `src/q3_cipher.py` (classical side), `src/q3_circuit.py` (builder), `src/q3_run.py` (run, record) | 2-round cipher with the PRESENT S-box, 8-bit key, 4-bit block. The oracle is built as reversible gates from the cipher and **two known plaintext pairs**; it contains no key. 16 qubits |
| Q4 circuit metrics | `src/q4_metrics.py` | One controlled modular multiplication for N = 15, 21, 35 (n = 4, 5, 6): qubits, gates, depth and cx count after transpiling to {cx, u} |
| Evidence gate | `src/evidence_gate.py` | Fails when a run has no record, a result does not follow from its counts, the question was not changed, a fit is rejected, or a builder holds a shortcut |
| Fit test | `src/fit_tests.py` | Binned chi-square, or an exact binomial test when only two bins remain |
| Gate list | `src/gatelist.py` | Now with measure, reset, classical control and `outcome_distribution()`, an exact numpy simulation of every measurement branch |

## What was checked without Qiskit (numpy second method)

- The iterative Shor circuit's exact outcome distribution equals the theory curve to 1e-13 for N = 15 (a = 7, 2, 11, 13) and N = 21 (a = 2, 5). So the feed-forward angles are right. It uses exactly 2n + 3 qubits (11, 13).
- The S-box becomes 20 reversible gates (at most 3 controls) and is right on all 16 inputs; the same synthesis works for random permutations.
- The Grover oracle (429 gates) is right on all 256 keys: the phase flips only for the key consistent with both pairs, and the state registers return to 0.
- Grover's success probability equals sin^2((2k + 1) theta) to 5e-13 for k = 0 .. 14; it peaks at 99.995 percent for k = 12. Two different secrets (0xA7, 0x3C) give two different recovered keys with the same code.
- The fit test was calibrated on simulated data: data drawn from the theory is rejected about as often as the significance level says, and wrong data is rejected. A bias found in a first version (sorting cells by what was observed) is fixed and has a regression test.
- The static guard finds no shortcut in the builders and does complain about the classical helper modules, so it has teeth.

## What needs Qiskit and is checked on the laptop

Aer's handling of the dynamic circuit (`tests/test_week3_aer.py`), the Aer runs of Q2 and Q3, and the Q4 transpilation.

## Producing the evidence (order matters; each command adds records)

```
python -m src.q2_shor --n 21 --time-round     # plan v3: time one round first; do not run N = 21 if the estimate is too long
python -m src.q2_shor --n 15                  # a = 7
python -m src.q2_shor --n 15 --a 11           # a different order: change the question
python -m src.q2_shor --n 21                  # optional, only if the time estimate allows
python -m src.q3_run --secret 0xA7 --curve    # success against iterations, one record each
python -m src.q3_run --secret 0x3C            # change the question
python -m src.q4_metrics
python -m src.evidence_gate                   # must print RESULT: PASS
```

Run them from a clean tree (nothing uncommitted except data/), so every record says `dirty: false`.

## Limits

- Toy sizes only. Q2 uses gate-level arithmetic, which is slow to simulate (N = 21 needs 13 qubits and about 7000 gates before transpilation).
- Q3 is a toy cipher, not AES. Real sizes are covered by published estimates.
- The Q2 circuit description file is a structure summary (a full gate listing would be tens of thousands of lines).
- Q4 numbers depend on the Qiskit version and the transpiler settings stored in each record.
- Not done: Q5 noise, Q6 BB84, Q7, Q8 hardware, Q9, Q10, Q11 quantum counting, Q14, Q15 (removed in the 4-week plan).
