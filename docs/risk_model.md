# Risk model (Phase 2, draft v0.2, 24 October 2026)

Status: **draft**. Items marked **OPEN** need a decision or a value from the v3 design or from sir. Nothing marked OPEN is a measured result. The assumption values in section 5 are **provisional**: chosen by Tarun on 24 October 2026 because sir has not yet given values. Every score, table and report that uses them must say "provisional assumptions" until sir confirms or changes them.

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

**All values in this section are provisional.** Chosen by Tarun, 24 October 2026, pending sir. Where Phase 1 already had a default in `src/risk.py`, that default is kept.

| Symbol | Meaning (my reading of the roadmap) | Provisional value | Why this value |
|---|---|---|---|
| X | how long the data must stay secret (shelf life) | 10 years | Phase 1 default. A hidden message that matters should stay secret for about a decade. |
| Y | time needed to migrate to post-quantum cryptography | 3 years | Phase 1 default. Both projects are small, so 3 years is generous. |
| Z | years until a quantum computer can break the key | headline 10, also shown at 5 and 20 | The roadmap asks for the range 5, 10, 20. The middle value is the headline. Phase 1 used 15, which is not in this range, so Phase 2 headline numbers are not comparable with Phase 1 numbers. |
| exposure | how exposed the system is, 0 to 1 | 0.5 (partner / ordinary channel) | The stego image or video is made to be sent over an ordinary channel to a known receiver, so an eavesdropper can capture it. The apps themselves are not public services, so 0.95 would overstate it. Range to test later: 0.1 and 0.95. |
| S | data sensitivity, 0 to 1 | 0.5 | Phase 1 default. |

Effect of Z on harvest-now-decrypt-later (H), using the Phase 1 formula `H = clamp(0.5 + (X + Y - Z) / 20)`. H applies to public-key confidentiality only; signatures get H = 0.

| Z | X + Y - Z | H |
|---|---|---|
| 5 | 8 | 0.90 |
| 10 | 3 | 0.65 |
| 20 | -7 | 0.15 |

**OPEN:** confirm that X, Y and Z in the roadmap mean what the table says (Mosca's inequality, as coded in `src/risk.py`).

**When sir gives values:** replace the table values, write sir's name and the date, remove "provisional", and re-run the scores. Results made with the old values stay labelled with the version they were measured on.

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

One lead for item 2, not confirmed: the four worked values in the roadmap are all consistent with overall = 0.6 x quantum + 0.4 x classical, and no other quantum weight fits all four. This must be checked against the v3 design before it is used.

## 8. Known limits

- The score ranks and compares; it does not predict.
- Weights and X, Y, Z are our choices, agreed with sir, and shown as a range.
- Layer rules depend on file names and on what the scanner can detect.
- Quantum runs show that the algorithm works at toy size. They are not evidence that RSA-1024 or RSA-2048 can be broken today.
