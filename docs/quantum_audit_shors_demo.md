# Audit: notebook/shors_demo.py (Week 1, Day 1)

Audited file: `notebook/shors_demo.py` in the repo as received (338 lines). Method: read the code and its two test files. Nothing was run in this audit, so no measured number is claimed here.

**Rules used.** The roadmap says "same rules as v3", and v3 was not available when this audit was written. I used the rules the 4-week roadmap states: Aer simulator only, toy size only, circuits built from gates, quantum never replaced by classical factoring, every run has an evidence record in `data/quantum_runs.json` labelled "Aer simulator, toy size", every number names its version. **Action for Tarun:** compare this list with the v3 rules and add any rule that is missing.

## Findings

| # | Severity | Lines | Finding | Fixed by |
|---|---|---|---|---|
| A1 | Info | 162-178, 194 | The N = 21 oracle is a permutation matrix built from classical arithmetic (`(multiplier * x) % n`, multipliers from `pow(a, 2**q, N21)`). Plan v3 rule 8 allows exactly this in Q1 ("building the unitary from pow(a, x, N) in Q1 is allowed"). It is not a gate-level circuit, so reports label it "matrix oracle"; the gate-level circuit is Q2. | Q2 (Week 3, Days 1-2) |
| A2 | High, fixed | 37-65 | N = 15 uses a fixed SWAP/X pattern. Plan v3 section 9 calls this the "compiled" N = 15 trap: the structure of the answer is baked into the gates, and rule 3 asks for code that works when N changes. **Fixed 24 October 2026:** `src/q1_circuit.py` builds the circuit from `pow(a, x, N)` for any N; the old patterns stay only as an independent reference in the tests. | `src/q1_circuit.py` |
| A3 | High, fixed for Q1 | whole file | No evidence record. Nothing writes `data/quantum_runs.json`; no label, no versions, no seed is stored. **Fixed for Q1:** `src/evidence.py` and `src/q1_shor.py` store the fields of plan v3 rule 4 and the seeds of rule 10. `shors_demo.py` itself still writes no record. | Evidence gate (Week 3, Day 2) |
| A4 | Medium | 115, 148, 206-207 | No seed on `run` or `transpile`. Results change on every run, so tests can only use wide windows (0.25-0.75, 0.15-0.45). | `src/quantum_env.py` (this Day) |
| A5 | Medium | 107-117, 144-150, 202-208 | Three near-identical runners. `run_shor_circuit` (107) looks unused. Each would need its own seed and record. | Replace with one `run_circuit` call (Day 4) |
| A6 | Low | 1-12, file name | Docstring is stale ("NOT yet executed", "Week 1, Day 4") and says `shor_demo.py` while the file is `shors_demo.py`. | Day 4 |
| A7 | Low | 27-28 | `sys.stdout.reconfigure(...)` runs at import time and changes the console for any module that imports this file. | Move into `main()` (Day 4) |
| A8 | Low | 324 | "thousands of logical qubits" is a number with no source or version. | Take it from `qubit_estimator.py` and name the version |
| A9 | Info | 224-232 | `classical_period` brute-forces the period. Acceptable for the narrated demo. It must never be imported by the analyzer or by `quantum_stage.py`. | Static guard test (Week 2, Day 1) |
| A10 | Info | 330, 333 | The demo passes the known factors (`expected`) and checks against them. The analyzer path has no known answer and must not do this. | Analyzer design (Week 4, Day 1) |
| A11 | Low | 19 | `numpy` is imported but not in `requirements.txt` (it comes with qiskit). | Add to requirements when pinning |
| A12 | Info | 137-141 | Post-processing tries only one continued-fraction denominator, no multiples of r. Correct for the toy cases, but the theory used for chi-square (Q1) must assume the same post-processing. | Q1 (Week 2, Day 3) |
| A13 | Medium | tests | Reliability tests run 5 x 100 (N = 15) and 5 x 200 (N = 21) simulations inside the default `pytest` run. | Marked `slow` (this Day) |

## What is already good

- Post-processing rejects wrong periods with `pow(a, r, n) == 1`, odd periods and `a^(r/2) = -1`.
- Counting qubits: 4 for N = 15, 8 for N = 21, with a comment on why.
- The demo's PASS check fails if any outcome gives factors other than the expected pair.

## Open item for Day 1

Time the N = 21 run on your laptop (13 qubits: 8 counting + 5 work) before Week 2, Day 3 and Week 3, Day 2:

```
python -c "import time,sys; sys.path.insert(0,'notebook'); import shors_demo as s; t=time.time(); s.run_shor_attempts_n21(200); print(round(time.time()-t,1),'s')"
```

Write the number and the qiskit / qiskit-aer versions here: `0.4 s for 200 shots on qiskit 2.6.1 / qiskit-aer 0.18.0, Python 3.14.0 (matrix oracle; time the gate-level circuit again in Q2)`.
