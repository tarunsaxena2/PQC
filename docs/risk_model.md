# Risk model (Phase 2, draft v0.1, 24 October 2026)

Status: **draft**. Items marked **OPEN** need a decision or a value from the v3 design or from sir. Nothing marked OPEN is a measured result.

## 1. What the percentage is

The risk percentage is a transparent weighted score from 0 to 100. It is **not a probability** that anyone will break the system. Every term, weight and input is written in one place so a reader can recompute it.

Every quantum result in this project comes from the Aer simulator at toy size (N = 15 and N = 21). Large sizes use a formula and are labelled "estimate".

Each result is reported three ways: **quantum %**, **classical %** and **overall %**, per project and per layer, with a sensitivity range. Every number in a report names the version of the code and data it was measured on.

## 2. What is scored

Two target projects at pinned commits. The pinned repositories are never edited.

| Project | Commit | Phase 1 findings |
|---|---|---|
| Final-Year-project-part1 (image) | bb6d944 | 21 |
| Secure-Video-Steganography (video) | 4514806 | 10 |

Source of the counts: `outputs/findings.json`, scanner version 5. Re-check them after Vaibhav re-runs `run_pipeline.py` on his clones (Week 1, Day 1).

## 3. Layers

| Layer | What it protects | Findings today (image / video) |
|---|---|---|
| encryption | the cipher that hides the payload (RSA key generation, encrypt, decrypt) | 21 / 9 |
| frame_key | the secret that picks which frames or pixels carry the payload | 0 / 1 |
| integrity | what detects a change to the payload | 0 / 0 |

Not seen by the scanner: the CRC integrity check in the video project is not cryptography, so it produces no finding. It is added as a declared fact in Week 3, Day 1. The image project has no frame-selection key in the findings. **OPEN:** confirm with Vaibhav whether the image project has a pixel-selection secret that the scanner cannot see.

## 4. How a finding gets its layer

Implemented in `src/layers.py`. The first matching rule wins. A finding is never changed or dropped.

| Rule | Condition | Layer |
|---|---|---|
| L1 | file name contains `frame_select` | frame_key |
| L2 | purpose is `sign` or `verify`, or the primitive is a hash | integrity |
| L3 | primitive is a cipher or key-exchange primitive (RSA, ECC, DH, DSA, AES, ...) | encryption |
| none | anything else | unassigned (shown in the report) |

These rules are our assumptions, not facts about the projects. L1 depends on a file name; if the video project renames the file, the rule must be updated. A test checks that no finding of the two pinned projects is unassigned.

## 5. Inputs that are assumptions

| Symbol | Meaning (my reading of the roadmap) | Value | Source |
|---|---|---|---|
| X | how long the data must stay secret (shelf life) | **OPEN** | sir, date **OPEN** |
| Y | time needed to migrate | **OPEN** | sir, date **OPEN** |
| Z | years until a quantum computer can break the key | shown as 5, 10 and 20 | sir, date **OPEN** |
| exposure | how exposed the system is (internal, partner, public) | **OPEN** | sir, date **OPEN** |

The reading of X, Y and Z follows Mosca's inequality as already coded in `src/risk.py` (margin = shelf life + migration time - years to attack). **OPEN:** confirm that this is what X, Y and Z mean in the roadmap.

## 6. What exists from Phase 1 and is reused

`src/risk.py` scores one finding from 0 to 100 as `100 * (0.40 Q + 0.25 C + 0.15 H + 0.10 E + 0.10 S * max(Q, C))`, where Q is the quantum term, C the classical weakness, H harvest-now-decrypt-later, E exposure and S data sensitivity. Bands: 80 Critical, 60 High, 35 Medium, below that Low. It uses 2n+3 logical qubits for RSA.

## 7. What Phase 2 adds

- One score per layer and per project, with quantum % and classical % shown separately.
- Weights in one file (`risk_weights.json`, Week 1, Day 3) and a sensitivity range from changing each weight by 20% (Week 2, Day 5).
- The same engine scores the migrated (ML-KEM-768 + AES-256-GCM) configuration, so the score drop is measured, not claimed.

**OPEN, needed from the v3 design before Day 3:**

1. What factors F1 to F6 are, and which of them feed the quantum and classical parts.
2. How quantum %, classical % and overall % are combined into one overall number.
3. The band limits for the Phase 2 score (the Phase 1 limits above may or may not carry over).
4. The worked values the Day 4 tests must reproduce (the roadmap lists four triples; I need the inputs that give each one).

## 8. Known limits

- The score ranks and compares; it does not predict.
- Weights and X, Y, Z are our choices, agreed with sir, and shown as a range.
- Layer rules depend on file names and on what the scanner can detect.
- Quantum runs show that the algorithm works at toy size. They are not evidence that RSA-1024 or RSA-2048 can be broken today.
