# Cross-review of the PQC modules (Tarun reviews Vaibhav), 2 November 2026

Roadmap section 2: "Tarun reviews every PQC module Vaibhav writes against FIPS 203 and 204 sizes." Reviewed: `pqc_stego/hybrid.py`, `pqc_stego/image_pqc.py`, `pqc_stego/video_pqc.py`, `pqc_stego/frame_select_v2.py`, and the sizes table in `data/pqc_recommendations.json`. Not reviewed here: `src/pqc_advisor.py` logic, the advisor pages, the export code.

Measured on: Python 3.12.3, kyber-py 1.2.0, dilithium-py 1.5.1, cryptography 46.0.6 (the sizes below were produced by running keygen, encaps and sign, not copied from the JSON). Every quantum result in this project is Aer simulator, toy size; none is involved in this review.

## 1. Sizes against FIPS 203, 204, 205

| Parameter set | Item | FIPS value (bytes) | `pqc_recommendations.json` | Measured |
|---|---|---|---|---|
| ML-KEM-512 | public key / secret key / ciphertext | 800 / 1632 / 768 | same | same |
| ML-KEM-768 | public key / secret key / ciphertext | 1184 / 2400 / 1088 | same | same |
| ML-KEM-1024 | public key / secret key / ciphertext | 1568 / 3168 / 1568 | same | same |
| ML-KEM (all) | shared secret | 32 | 32 | 32 |
| ML-DSA-44 | public key / secret key / signature | 1312 / 2560 / 2420 | same | same |
| ML-DSA-65 | public key / secret key / signature | 1952 / 4032 / 3309 | same | same |
| ML-DSA-87 | public key / secret key / signature | 2592 / 4896 / 4627 | same | same |
| SLH-DSA-SHA2-128s | public key / secret key / signature | 32 / 64 / 7856 | same | not measured (no library installed); matches FIPS 205 |
| AES-256-GCM | key / nonce / tag | 32 / 12 / 16 | same | not measured separately; the constants are used in `hybrid.py` |
| HKDF-SHA256 | maximum output | 255 x 32 = 8160 | 8160 | not measured (follows from RFC 5869) |

Result: no size is wrong. `hybrid.py` uses EK 1184, DK 2400, KEM ciphertext 1088, nonce 12, tag 16, so the fixed blob overhead is 1116 bytes, which is what `image_pqc.py` and `attack_evidence.md` use (1129 bytes for a 13-byte message).

## 2. What each module does right

| Module | Check | Result |
|---|---|---|
| `hybrid.py` | The AES key comes from HKDF-SHA256 over the ML-KEM shared secret, and the KEM ciphertext is part of the HKDF info | OK. The key is tied to that exact ciphertext |
| `hybrid.py` | A changed byte anywhere in the blob or the associated data fails | OK. ML-KEM uses implicit rejection, so a changed KEM ciphertext shows up as a GCM tag failure; the docstring says so |
| `hybrid.py` | Key and blob lengths are checked before use | OK (`EK_BYTES`, `DK_BYTES`, `OVERHEAD_BYTES`) |
| `image_pqc.py` | Capacity formula | OK. Hex text doubles the size: `(w*h*3 - 32) // 8 // 2 - 1116` |
| `video_pqc.py` | The receiver needs two secrets (decapsulation key and frame key) and the reason is stated | OK. The frame key cannot come from the KEM secret because the KEM ciphertext sits in the frames the key selects |
| `video_pqc.py` | Pinned code is imported, never edited, and a different copy on `sys.path` is refused | OK |
| `frame_select_v2.py` | Uniform choice of frames | OK. 64-bit draws with rejection above the largest multiple of `total_frames`, so no modulo bias; every index 0 to total-1 is reachable |
| `frame_select_v2.py` | Claim about Grover | OK as worded ("about 2^128 work against a 256-bit key") |

## 3. Things to fix or know (none is a blocker for the sizes)

| # | Finding | Where | Suggested action |
|---|---|---|---|
| 1 | NIST IR 8547 is no longer a draft. NIST published the final report on 27 October 2026. The file still says "Initial public draft, 12 November 2024" and "check status before quoting it as final" | `data/pqc_recommendations.json` (sources), `docs/pqc_sizes_verification.md` | Change the entry to the final report (27 October 2026). The two dates we quote, deprecated after 2030 and disallowed after 2035, are unchanged in the final report. Cite the NIST page (nist.gov, NIST IR 8547). No test pins the old wording |
| 2 | `attack_evidence.md` was measured with qiskit 2.5.2 and qiskit-aer 0.17.2, but `requirements.txt` pins 2.6.1 and 0.18.0 | `docs/attack_evidence.md`, header and section 2 | The header already says so, which satisfies "every number names its version". Before the v2.0.0 tag, re-run section 2 (toy Shor attack) on the pinned versions, or keep the note. Sections 3 to 5 do not use qiskit |
| 3 | The video attack numbers (17 of 20 joins, 0.15 false positives per video) come from synthetic random frames | `docs/attack_evidence.md` section 5 | Already listed under "Not shown". Keep it in the final report |

## 4. Text for `docs/risk_validation.md`, section 6 (consistency with the attacks)

The section says "Still to do: compare with `docs/attack_evidence.md`". `attack_evidence.md` now exists. Replace the "Still to do" bullet with this (all scores are the ones already in `docs/risk_model.md` section 8, weights v1.0):

| Layer | What the attack evidence shows | Counted as | Score (overall %) |
|---|---|---|---|
| Image L1, textbook RSA | R-channel module: 8-bit modulus, 2000 of 2000 keys broken by factoring or by a lookup table, message recovered (`attack_evidence.md` section 1) | broken | 95.5 |
| Video L1, textbook RSA | Plan v3 reports a break on a local 95-bit copy; not re-measured here, and no attack on the real sizes was run (section 6 of the evidence) | reported, not re-measured | 71.8 |
| Video L2, SHA-256 frame key | A key-free header scan found every data frame in 20 of 20 trials on the PQC variant, which uses the same pinned header format. The scan was not run on the pinned selector itself | exposure bypassed | 35.8 |
| Video L3, CRC32 | No attack in the evidence file | not classified | 30.4 |
| PQC variants (image L1, video L1, L2, L3 after migration) | Nothing to factor; the attacker's own ML-KEM key fails; a changed bit is rejected (20 of 20 on video) | not broken by the attacks we tried | 4.7, 4.6, 7.3, 7.3 |

The ordering holds: the lowest score among layers that were broken or bypassed (35.8) is above the highest score among layers that were not broken (7.3). CRC32 (30.4) was not attacked, so it is not part of the check. This is an ordering check, not a calibration, and "not broken" means the attacks we tried failed, not that the layer is secure.
