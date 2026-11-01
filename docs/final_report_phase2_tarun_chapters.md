# Final report, Phase 2: Tarun's chapters (draft, 2 November 2026)

Two chapters to paste into the Phase 2 part of the final report: "Risk score" and "Quantum Lab". Every number comes from `docs/risk_model.md`, `docs/risk_validation.md`, `docs/quantum_lab_week3.md`, `docs/analyzer_quantum_stage.md`, `data/quantum_runs.json` and `data/quantum_metrics.json`. Text in [square brackets] is still to be filled or confirmed before submission.

---

## A. Risk score (Phase 2)

### A.1 What the percentage means

The risk score is a transparent weighted score from 0 to 100. It is **not a probability** that anyone attacks the system. Every factor, weight and threshold is written in one file (`data/risk_weights.json`, version v1.0) and tested. Each result is given as quantum %, classical % and overall %, per layer and per project, with a range over three quantum-computer arrival scenarios (Z = 5, 10, 20 years) and a sensitivity range over the weights.

Measured on: weights v1.0, scanner 0.4.0, assumptions X = 5, Y = 2, Z = 10. [These assumptions are our proposals; replace with the values agreed with sir and the date, then re-run `python -m src.risk_pipeline --project both`.]

### A.2 What is scored

Four layers are defined; two projects are scored.

| Layer | Image project (bb6d944) | Video project (4514806) |
|---|---|---|
| L1 encryption | textbook RSA | textbook RSA |
| L2 frame-selection key | none | SHA-256 of a typed passphrase |
| L3 integrity | none | CRC32 |
| L5 signature | none | none (not scored) |

The hiding layer (LSB, XOR-LSB) is measured by steganalysis and is not part of the percentage. Phase 1 found 21 findings in the image project and 10 in the video project.

### A.3 Factors and formulas

| Factor | Meaning | Applies to |
|---|---|---|
| F1 quantum exposure | 100 if Shor breaks the public key; 10, 30 or 60 for a Grover-weakened symmetric key or hash by effective bits; 5 for NIST PQC with AES-256 | all layers |
| F2 qubit cost | from q = 2n + 3 logical qubits, limited to 20 to 100 | Shor-broken layers |
| F3 classical key weakness | modulus 512 bits or less = 100, below 1024 = 80, below 2048 = 50, 2048 or more = 10 | Shor-broken layers |
| F4 construction weakness | no padding and deterministic = 100 down to AES-GCM or OAEP = 5 | all layers |
| F5 data lifetime | Mosca's rule 100 x (X + Y) / Z, limited to 100, multiplied by F1 / 100 | all layers |
| F6 exposure | keyless = 100, keyed but bypassable = 90, keyed = 30, multiplied by the layer's weakness | all layers |

Quantum % = 0.50 F1 + 0.25 F2 + 0.25 F5. Classical % = 0.40 F3 + 0.30 F4 + 0.30 F6. Overall % = 0.60 quantum + 0.40 classical. A project score is 0.7 x the worst layer + 0.3 x the average. Bands: below 25 Low, 25 to 49 Moderate, 50 to 74 High, 75 and above Critical.

The code reproduces the four reference values of the plan to the decimal (X = 5, Y = 2, Z = 10):

| Case | Quantum % | Classical % | Overall % |
|---|---|---|---|
| RSA-512 without padding | 84.1 | 100.0 | 90.4 |
| RSA-1024 without padding | 81.6 | 80.0 | 80.9 |
| RSA-2048 with OAEP | 79.1 | 8.5 | 50.8 |
| ML-KEM-768 + AES-256-GCM | 4.5 | 5.0 | 4.7 |

RSA-2048 with OAEP is still High because Shor's algorithm breaks it; padding only fixes classical weaknesses.

### A.4 Results

| Project | Layer | Quantum % | Classical % | Overall % | Band |
|---|---|---|---|---|---|
| Image | L1 encryption (worst of 8 and 256 bits) | 92.5 | 100.0 | 95.5 | Critical |
| Video | L1 encryption (2048 bits, UI default) | 79.1 | 61.0 | 71.8 | High |
| Video | L2 frame key | 9.0 | 76.0 | 35.8 | Moderate |
| Video | L3 integrity (CRC32) | 0.0 | 76.0 | 30.4 | Moderate |
| Video | project | 64.1 | 74.5 | 64.1 | High |

The image project scores highest because its keys are tiny (the R-channel module uses a modulus below 256, at most 8 bits) and its ciphertext can be read without a key. The video project is not safe: its encryption layer is High even at the default size, and a user who picks 1024 bits in the interface moves it to Critical (79.7). The inputs of the video L2 and L3 layers are our proposals, because the plan gives no F4 or F6 for them.

### A.5 Before and after migration

The same engine scores the migrated configuration of every scored layer.

| Project | Layer | Before % | After % |
|---|---|---|---|
| Image | L1: ML-KEM-768 + AES-256-GCM | 95.5 (Critical) | 4.7 (Low) |
| Video | L1: ML-KEM-768 + AES-256-GCM | 71.8 (High) | 4.6 (Low) |
| Video | L2: random 256-bit key, HKDF/HMAC over all frames | 35.8 (Moderate) | 7.3 (Low) |
| Video | L3: AES-256-GCM tag | 30.4 (Moderate) | 7.3 (Low) |
| Video | project | 64.1 (High) | 7.0 (Low) |

The score drops for every migrated layer but does not reach zero: F1 is 5 after ML-KEM and 10 for a Grover-weakened 256-bit key. That floor comes from the model, not from a measured weakness. The migrated numbers are scored, not measured on running prototypes. The video hiding layer stays weak: a key-free header scan found every data frame in 20 of 20 trials on the PQC variant.

### A.6 How far the score can be trusted

- **Reference order and monotonic behaviour.** RSA-512 without padding (90.4) > RSA-1024 without padding (80.9) > RSA-2048 with OAEP (50.8) > ML-KEM-768 + AES-256-GCM (4.7). A bigger key, added padding or a later Z never raises a score. These are tests in `tests/test_risk_score.py` and `tests/test_risk_validation_doc.py`.
- **Sensitivity to the weights.** Each weight changed by 20 percent one at a time and 1000 random draws (1017 weight sets), each at Z = 5, 10, 20. The three rankings (image before > video before, image before > image after, video before > video after) held in all 3051 combinations. The band of the video encryption layer is not stable: it is High at the base weights but reaches Critical in some sets at Z = 5 and Z = 10. Both migrated cases stay Low in every set.
- **Consistency with the attacks.** The layers that were broken or bypassed score 35.8 to 95.5; the layers that none of our attacks broke (the PQC variants) score 4.6 to 7.3. [Paste the table from `docs/review_pqc_modules_week4.md` section 4 once it is in `risk_validation.md`.]

### A.7 Limits

- The weights are our choice and are not fitted to data; there is no ground truth for a probability.
- X, Y, Z and exposure are assumptions [until agreed with sir].
- Only the encryption layer is in the sensitivity study. Thresholds, factor definitions and X, Y are not varied.
- Layer assignment depends on file names and on what the scanner can detect.
- Several readings were ours (F3 band edges, F4 = 5 for AES-GCM and any sound keyed construction, worst case when a layer has several key sizes). They are listed in `docs/risk_model.md` section 7.
- Quantum runs show that the algorithms work at toy size. They are not evidence that RSA-1024 or RSA-2048 can be broken today.

---

## B. Quantum Lab

### B.1 Purpose and rules

The Quantum Lab runs real quantum circuits, built gate by gate, on the Qiskit Aer **simulator at toy size**, and keeps an evidence record for every run. It supports the risk score; it does not break real keys. Rules kept throughout: results come only from measured outcomes; no classical shortcut inside a circuit builder (a static guard scans the builders); every run is saved in `data/quantum_runs.json` with its seed, versions, counts, circuit description and code commit; and a result is labelled "Aer simulator, toy size".

Measured on: Python 3.14.0, qiskit 2.6.1, qiskit-aer 0.18.0 (stored in each record). [Number of run records: take it from `python -m src.evidence_gate` before submission.]

### B.2 What was built

| Item | Code | What it is |
|---|---|---|
| Q1 Shor, matrix oracle | `src/q1_circuit.py`, `src/q1_shor.py` | Controlled modular multiplication as a matrix built from the arithmetic, inverse QFT from gates |
| Q2 Shor, gate level | `src/q2_arith.py`, `src/q2_circuit.py`, `src/q2_shor.py` | Beauregard's modular arithmetic, iterative phase estimation with one control qubit, mid-circuit measurement, reset and classical feed-forward; 2n + 3 qubits |
| Q3 Grover | `src/q3_cipher.py`, `src/q3_circuit.py`, `src/q3_run.py` | Toy 2-round cipher with the PRESENT S-box, 8-bit key, 4-bit block; the oracle is reversible gates built from the cipher and two known plaintext pairs and contains no key; 16 qubits |
| Q4 circuit metrics | `src/q4_metrics.py` | One controlled modular multiplication compiled to {cx, u} for N = 15, 21, 35 |
| Evidence gate | `src/evidence_gate.py` | Fails if a run has no record, a result does not follow from its counts, the question was not changed, a measured distribution is rejected by its theory, a version is dirty, or a builder holds a shortcut |

### B.3 Results

Shor (success = the measured value gives a period from which two factors of N follow):

| Run | Counting bits | Shots | Success | Theory | Fit (chi-square p) |
|---|---|---|---|---|---|
| Q1, N = 15, a = 7 | 4 | 1024 | 50.1 % | 50.0 % | 0.81 |
| Q1, N = 21, a = 2 | 8 | 1024 | 28.6 % | 28.6 % | 0.79 |
| Q2 gate level, N = 15, a = 7 | 4 | 1024 | 50.0 % | 50.0 % | 0.73 |
| Q2 gate level, N = 15, a = 11 | 4 | 1024 | 51.0 % | 50.0 % | 0.53 |
| Q2 gate level, N = 21, a = 2 | 6 | 256 | 0.4 % (1 shot) | 0.5 % | 0.80 |

The Q2 circuit for N = 15 uses 11 qubits and, for a = 7, about 1500 gates (depth 807); N = 21 uses 13 qubits and about 7400 gates (depth 3476). The N = 21 gate-level run keeps only 6 counting bits to stay simulable, so the factors appear in about 0.5 % of shots. One success in 256 shots is what the theory expects, and the distribution fits, but it is a thin demonstration; at 256 shots a run finds factors with a probability of about 73 % (our calculation from the theory rate). Q1 (matrix oracle) gives the stronger statistics for N = 21.

Grover on the toy cipher (secret key 0xA7, 1024 shots per point, iterations 0 to 15): the success probability follows sin^2((2k + 1) theta). It rises from 0.7 % at k = 0 to 100 % at k = 12 (theory 99.995 %), then falls (98 % at k = 13, 86 % at k = 15). Every point fits its theory (smallest chi-square p = 0.054, at k = 10). A second secret (0x3C) recovered at k = 12 gives a different key from the same code, which is the "change the question" check.

Circuit cost (Q4, one controlled modular multiplication after compiling; the full-run figure is an **estimate** of 2n rounds, not a measurement):

| N | n | Logical qubits | Gates before compiling | CX after compiling | Estimated CX for a full run |
|---|---|---|---|---|---|
| 15 | 4 | 11 | 770 | 1532 | 12256 |
| 21 | 5 | 13 | 1221 | 2292 | 22920 |
| 35 | 6 | 15 | 1852 | 3468 | 41616 |

### B.4 The Stego Analyzer's quantum stage

`stego_analyzer/quantum_stage.py` takes a toy RSA public key (n, e) and a ciphertext as integers, runs the Q2 Shor circuit, takes the factors only from the measured counts, then finishes the attack with ordinary modular arithmetic. It returns one of five states: `broken_toy`, `toy_no_factors`, `factored_only`, `not_toy` and `invalid_input`. For sizes above the toy limit nothing is attacked: `stego_analyzer/estimate.py` gives a labelled estimate with logical-qubit counts from the formulas 2n + 3 and 3n + 0.002 n lg n, and it never gives a time to break a key. The estimate uses the same engine as the risk score (F1, F2). The analyzer's evidence records are marked with the context `stego_analyzer`. [Add the end-to-end result on the labelled image test set once Vaibhav's detector, extractor and cipher identifier are merged.]

### B.5 Limits

- Toy sizes only (N = 15, 21, 35). The simulator cost grows quickly with N; no result here says anything about 1024 or 2048-bit keys.
- Q3 is a toy cipher, not AES. Real sizes are covered only by published estimates, flagged for checking before quoting.
- Q4 numbers depend on the Qiskit version and transpiler settings stored in each record.
- Not done (removed in the 4-week plan): noise models, BB84 and E91, hardware runs, quantum random numbers, variational steganalysis, discrete-log Shor, quantum counting, Shor for N = 35 and extrapolation of Q4 to 1024 and 2048 bits.
