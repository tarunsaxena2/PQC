# Risk model (Phase 2, draft v0.6, 25 October 2026)

Source: Team Task Plan v3, section 4 (design) and section 5 (assumptions). Code: `src/risk_score.py` (the engine) and `src/risk_pipeline.py` (findings to scores). Weights: `data/risk_weights.json` (**version v1.0**, frozen 25 October 2026; see the changelog in section 11). Layer facts: `data/risk_layer_facts.json`. Before and after: `src/risk_before_after.py`. Sensitivity: `src/risk_sensitivity.py`. Dashboard page: `src/pqcweb/page_risk_score.py`. Tests: `tests/test_risk_score.py`, `tests/test_risk_pipeline.py`.

The assumption values in section 4 below are the **proposals of plan v3 and are not yet agreed with sir**. Every score, table and report that uses them must say "provisional assumptions" until sir confirms or changes them.

## 1. What the percentage is

A transparent weighted score from 0 to 100. It is **not a probability** that anyone attacks the system. Every factor, weight and threshold is written down in one file and tested. Every quantum result in this project comes from the Aer simulator at toy size; larger sizes use a formula and are labelled "estimate".

Each result is reported as **quantum %**, **classical %** and **overall %**, per layer and per project, with a range over Z = 5, 10, 20 and, from Week 2, a sensitivity range. Every number in a report names the version of the code and data it was measured on.

## 2. What is scored

| Project | Pinned commit | Phase 1 findings |
|---|---|---|
| Final-Year-project-part1 (image) | bb6d944 | 21 |
| Secure-Video-Steganography (video) | 4514806 | 10 |

Source of the counts: `outputs/findings.json`, scanner version 0.4.0 (schema 1.1). Checked on 29 October 2026: `python run_pipeline.py --project both` was run on the two pinned commits above (full hashes in `docs/day1_setup.md`), the output was UNCHANGED, and the per-project counts in `findings.json` are 21 and 10 (31 in total). `tests/test_week1_docs.py` compares this table with `findings.json` on every test run.

## 3. Layers

| Layer | Meaning | Image project | Video project | Findings today (image / video) |
|---|---|---|---|---|
| L1 encryption | cipher that hides the payload | textbook RSA | textbook RSA (function default 1024 bits; UI offers 1024, 2048, 3072) | 21 / 9 |
| L2 frame-selection key | secret that picks the frames | none (keyless embedding) | SHA-256 of a passphrase (scored from provisional declared inputs) | 0 / 1 |
| L3 integrity | detects change to the payload | none | CRC32 (not cryptographic; a key-check oracle; declared, no scanner finding) | 0 / 0 |
| L5 signature | sender authenticity | none | none | not scored today |

The hiding layer (LSB, XOR-LSB) is measured by steganalysis and is **not part of the percentage**. CRC32 is not cryptography, so the scanner produces no finding for it; it is a declared fact in `data/risk_layer_facts.json`.

**How a finding gets its layer** (`src/layers.py`, first match wins; a finding is never changed or dropped):

| Rule | Condition | Layer |
|---|---|---|
| L1 | file name contains `frame_select` | frame key |
| L2 | purpose is `sign` or `verify`, or the primitive is a hash | integrity |
| L3 | primitive is a cipher or key-exchange primitive | encryption |
| none | anything else | unassigned (shown in the report) |

These rules are assumptions, not facts about the projects. A test checks that no finding of the two pinned projects is unassigned.

## 4. Assumptions (provisional, from plan v3 section 5)

| Input | Meaning | Provisional value | Agreed with sir |
|---|---|---|---|
| X | years the hidden message must stay secret | 5 (also test 2 and 10) | date: ______ |
| Y | years needed to migrate to a post-quantum scheme | 2 | date: ______ |
| Z | years until a large quantum computer exists | 10 central, scenarios 5 and 20 | date: ______ |
| Exposure | who can obtain the stego file | assume it is public | date: ______ |
| Attacker | what the attacker has | stego file and public key, no secret | date: ______ |
| Analyzer scope | what the Stego Analyzer accepts | our own image formats only | date: ______ |

These values are in `data/risk_weights.json` under `assumptions` until Vaibhav stores the agreed ones in `data/manual_facts.json` with the date (Week 1, Day 3). When sir gives values, replace them, write his name and the date, remove "provisional", and re-run the scores. Results made with old values stay labelled with the version they were measured on.

The worked reference values in section 6 are computed with X = 5, Y = 2, Z = 10.

## 5. Factors and formulas

Six factors, each 0 to 100, higher = riskier.

| Factor | How it is scored |
|---|---|
| F1 quantum exposure | Shor-broken public key = 100. Grover-weakened symmetric or hash: effective bits 128 or more = 10, 112 to 127 = 30, below 112 = 60. NIST PQC (ML-KEM, ML-DSA, SLH-DSA) with AES-256 = 5 |
| F2 qubit cost | q = 2n + 3 logical qubits. 100 x (1 - (log10(q) - 2) / 3), limited to 20 to 100. Shor-broken layers only |
| F3 classical key weakness | Modulus up to 512 bits = 100, below 1024 = 80, below 2048 = 50, 2048 or more = 10 |
| F4 construction weakness | No padding and deterministic = 100. Deterministic framing or key-check oracle = 80. Padding without AEAD = 40. AES-GCM or OAEP = 5 |
| F5 data lifetime | Mosca: 100 x (X + Y) / Z, limited to 100. Gated: F5_eff = F5 x F1 / 100 |
| F6 exposure | Ciphertext extractable without a secret: keyless = 100. Keyed but bypassable (video header scan) = 90. Keyed and not bypassable = 30. Gated: F6_eff = F6 x max(F3, F4) / 100; if F3 does not apply, F4 alone |

| Quantity | Formula |
|---|---|
| Quantum % | 0.50 F1 + 0.25 F2 + 0.25 F5_eff |
| Classical % | 0.40 F3 + 0.30 F4 + 0.30 F6_eff |
| Overall % | 0.60 Quantum + 0.40 Classical |
| Project score | 0.7 x worst layer + 0.3 x average of layers |
| Bands | below 25 Low, 25 to 49 Moderate, 50 to 74 High, 75 and above Critical |

A factor that does not apply to a layer is left out and the other weights in its group are re-scaled. F2 and F3 apply only to Shor-broken public-key layers.

## 6. Worked reference values

Reproduced by the code and checked by `tests/test_risk_score.py` (X = 5, Y = 2, Z = 10; F6 = 100, keyless).

| Case | Quantum % | Classical % | Overall % |
|---|---|---|---|
| RSA-512 without padding | 84.1 | 100.0 | 90.4 |
| RSA-1024 without padding | 81.6 | 80.0 | 80.9 |
| RSA-2048 with OAEP | 79.1 | 8.5 | 50.8 |
| ML-KEM-768 + AES-256-GCM | 4.5 | 5.0 | 4.7 |

RSA-2048 with OAEP still scores High because Shor's algorithm breaks it; padding fixes classical weaknesses only. The ML-KEM layer scores Low because every factor that depends on a breakable algorithm is gated by F1, and exposure is gated by the layer's weakness.

## 7. Readings and extensions I had to choose

Plan v3 does not settle these. They are our choices, written here so they can be challenged.

1. **F3 band edges.** "Up to 512 = 100, below 1024 = 80, below 2048 = 50, 2048 or more = 10" is read as: 512 or less = 100; 513 to 1023 = 80; 1024 to 2047 = 50; 2048 or more = 10. This reading reproduces the RSA-1024 worked value (80.0).
2. **F4 for AES-GCM and OAEP** is 5; plan v3 gives a range of 0 to 10 and the worked values use 5.
3. **Grover effective bits** are the key (or preimage) bits divided by 2: AES-256 and SHA-256 give 128.
4. **Bands use the score rounded to one decimal**, so the number shown and the band always agree.
5. **Project quantum % and classical %** use the same weakest-link rule as the project score. Plan v3 defines the rule only for the project score.
6. **Inputs for the video layers (our proposal, not in plan v3; to be confirmed with sir).**
   - L2 frame key, SHA-256 of a passphrase: F1 = Grover on a 256-bit hash, 128 effective bits, so 10. F4 = 80 (deterministic framing: the pattern is fully determined by the passphrase, with no salt, and the digest only reaches frames 0 to 255). F6 = 90 (the header scan finds the data without the key). F2 and F3 do not apply.
   - L3 integrity, CRC32: F1 = 0 (a new kind, `non_crypto`: no quantum attack applies to a checksum). F4 = 80 (it works as a key-check oracle, plan v3 section 4). F6 = 90 (the CRC is stored with the hidden data). F2, F3 do not apply, so the quantum % is 0 and the layer is scored on its classical weakness only.
   Both are marked `provisional` in `data/risk_layer_facts.json` and in the dashboard.
7. **Assumptions are in `risk_weights.json`** for now so that the code runs; the agreed values move to `manual_facts.json` once sir has agreed them.
8. **Several sizes in one layer.** The image project uses two RSA key paths. The layer is scored at each confirmed size and the layer result is the **worst case** (highest overall). Sizes that are only defaults and not used (`is_default`) are ignored.
9. **Which size counts.** Only confirmed sizes are used: the scanner's size after the confirmed `size_overrides` of `data/manual_facts.json`. A layer without a confirmed size, or without known padding, is reported as `not_scored` with the reason. Nothing is guessed.
10. **F6 kinds** (`keyless` for the image project, `keyed_bypassable` for the video project) come from plan v3 section 4 and are stored with their source in `data/risk_layer_facts.json`.
11. **Pending layers.** A layer whose facts say `pending`, or whose inputs are unknown, is listed as not scored and the project is marked **partial**; its project score covers only the layers that were scored. After weights v1.0 no layer is pending.
12. **Checksums.** `non_crypto` is a fourth F1 kind with the value 0 (weights v1.0). Without it CRC32 could only be scored as Shor-broken, Grover-weakened or post-quantum, none of which is true.
13. **The migrated configuration** replaces every scored layer: L1 by ML-KEM-768 + AES-256-GCM with HKDF (F1 = 5); L2 by a random 256-bit key with HKDF/HMAC-SHA-256 over all frames (F1 = 10); L3 by the AES-256-GCM tag instead of CRC32 (F1 = 10). F4 = 5 for all of them ("aead_or_oaep" is the lowest construction-weakness level; for an HMAC-based derivation it means "no known construction weakness", not "this is an AEAD"). The exposure kind is unchanged, because the video header scan still finds the data. These are scored, not measured on running prototypes.

## 8. Scores (25 October 2026)

Commands: `python -m src.risk_pipeline --project both` (output `outputs/risk_scores.json`) and `python -m src.risk_before_after` (output `outputs/risk_before_after.json`). Weights v1.0, provisional assumptions X = 5, Y = 2, Z = 10, scanner 0.4.0. All three layers of the video project are scored; the inputs of its L2 and L3 are our proposals.

| Project | Layer | Quantum % | Classical % | Overall % | Band |
|---|---|---|---|---|---|
| Image (bb6d944) | L1 encryption (8 bits, worst of 8 and 256) | 92.5 | 100.0 | 95.5 | Critical |
| Image | **project** | 92.5 | 100.0 | **95.5** | Critical |
| Video (4514806) | L1 encryption (2048 bits, UI default) | 79.1 | 61.0 | 71.8 | High |
| Video | L2 frame key (SHA-256 of a passphrase) | 9.0 | 76.0 | 35.8 | Moderate |
| Video | L3 integrity (CRC32) | 0.0 | 76.0 | 30.4 | Moderate |
| Video | **project** (0.7 x worst + 0.3 x average) | 64.1 | 74.5 | **64.1** | High |

Over Z = 5, 10, 20 (overall %): image L1 100.0, 95.5, 90.2; video L1 76.3, 71.8, 66.6; video L2 36.4, 35.8, 35.1; video L3 30.4, 30.4, 30.4 (a checksum has no quantum part, so Z does not matter).
Video key-size scenarios for L1 (overall %): 1024 bits 79.7, 2048 bits 71.8, 3072 bits 71.0. A user who picks 1024 in the UI moves the video encryption layer from High to Critical.

### Before and after migration

| Project | Layer | Before % | After % | Drop |
|---|---|---|---|---|
| Image | L1 encryption: ML-KEM-768 + AES-256-GCM | 95.5 Critical | 4.7 Low | 90.8 |
| Image | project | 95.5 Critical | 4.7 Low | 90.8 |
| Video | L1 encryption: ML-KEM-768 + AES-256-GCM | 71.8 High | 4.6 Low | 67.2 |
| Video | L2 frame key: random 256-bit key, HKDF/HMAC over all frames | 35.8 Moderate | 7.3 Low | 28.5 |
| Video | L3 integrity: AES-256-GCM tag | 30.4 Moderate | 7.3 Low | 23.1 |
| Video | project | 64.1 High | 7.0 Low | 57.1 |

The score drops for every migrated layer, with the same engine. It does not reach zero: F1 is 5 after ML-KEM and 10 for a Grover-weakened 256-bit key, and F5 is gated by F1. The remaining floor is a modelling floor, not a measured weakness. The video hiding layer is not part of the percentage and stays weak: the header scan still finds the data.

What these numbers say: the image project scores higher than the video project because its keys are tiny (F3 = 100) and the ciphertext is keyless (F6 = 100). What they do not say: the video project is safe. Its encryption layer is High even at the UI default, because textbook RSA has no padding and Shor's algorithm breaks 2048 bits.

## 9. How the score is shown to be trustworthy

- Reference order and monotonic tests: a bigger key or added padding never raises a score; RSA-512 without padding > RSA-1024 without padding > RSA-2048 with OAEP > ML-KEM-768 + AES-256-GCM.
- Z scenarios 5, 10 and 20: a smaller Z never lowers a score.
- Sensitivity (`python -m src.risk_sensitivity`, output `outputs/risk_sensitivity.json`): each weight changed by 20 percent one at a time (16 sets), plus 1000 random draws where every weight is multiplied by a random number between 0.8 and 1.2; each set is scored at Z = 5, 10, 20. Weights v1.0 (the values that matter here are those of v0.1; v1.0 only added an entry), provisional assumptions. Results for the encryption layer (overall %, lowest .. highest over all weight sets):

| Case | Z = 5 | Z = 10 | Z = 20 |
|---|---|---|---|
| Image, before | 100.0 .. 100.0 | 93.6 .. 96.9 (base 95.5) | 86.1 .. 93.4 |
| Video, before | 71.0 .. 81.1 | 67.1 .. 77.1 (base 71.8) | 61.6 .. 72.4 |
| Image, after (ML-KEM-768 + AES-256-GCM) | 5.0 .. 5.0 | 4.6 .. 4.8 | 4.1 .. 4.6 |
| Video, after | 4.9 .. 4.9 | 4.5 .. 4.7 | 4.0 .. 4.4 |

  All three rankings held in every weight set and every Z (3051 of 3051): image before > video before, image before > image after, video before > video after. The band of the video layer is not stable: it is High at the base weights but Critical in some weight sets at Z = 5 and Z = 10 (the range crosses 75). Both migrated cases stay Low in every set.
  What this does not cover: only the weights change. Thresholds, factor definitions and X, Y are not varied, and Z is shown as three scenarios. Only the encryption layer (L1) is varied; the frame-key and integrity layers are not in the sensitivity study.
- Consistency with attacks (Week 2): layers we really broke must score higher than layers we did not.
- Before and after (Week 3): the same engine scores the migrated configuration of every scored layer (section 8).

## 10. Known limits

- The score ranks and compares; it does not predict.
- Weights are our choice and are not fitted to data. There is no ground truth for a probability.
- X, Y, Z and exposure are assumptions until sir agrees them.
- Layer rules depend on file names and on what the scanner can detect.
- The inputs of the video frame key and CRC32 layers are our proposals; plan v3 names these layers but gives no F4 or F6 for them. Their scores (35.8 and 30.4) are only as good as those inputs.
- The migrated configuration is scored, not measured on running prototypes, and its floor comes from F1.
- The worst-case rule for several sizes is our choice; scoring the 256-bit path alone would give 91.9 for the image project.
- The "after" cases are the encryption layer replaced by ML-KEM-768 + AES-256-GCM with the same exposure kind. They are not yet scored from the prototypes (Week 3).
- Quantum runs show that the algorithm works at toy size. They are not evidence that RSA-1024 or RSA-2048 can be broken today.

## 11. Changelog of the weights file

- **v0.1** (24 October 2026): the values of plan v3 section 4.
- **v1.0** (25 October 2026): added `f1.non_crypto = 0` for checksums such as CRC32. No existing weight, threshold or band changed. The sensitivity study found the rankings stable, so nothing else needed to change. `tests/test_weights_frozen.py` guards every value, and a second test checks that v1.0 changed nothing of v0.1 except the new entry.
