# PQC sizes and dates: verification

Author: Vaibhav Gautam. Phase 2, Week 1, Day 2. Date: 29 October 2026.
Measured with kyber-py 1.2.0 and dilithium-py 1.5.1 (the versions in `requirements.txt` at this commit). Re-checked by `tests/test_pqc_advisor.py` on every test run.

## Sizes in bytes

| Parameter set | Standard | Public key | Secret key | Ciphertext / signature | Shared secret | Measured here |
|---|---|---|---|---|---|---|
| ML-KEM-512 | FIPS 203 | 800 | 1632 | 768 | 32 | yes |
| **ML-KEM-768** (our choice) | FIPS 203 | 1184 | 2400 | 1088 | 32 | yes |
| ML-KEM-1024 | FIPS 203 | 1568 | 3168 | 1568 | 32 | yes |
| ML-DSA-44 | FIPS 204 | 1312 | 2560 | 2420 | n/a | yes |
| ML-DSA-65 | FIPS 204 | 1952 | 4032 | 3309 | n/a | yes |
| ML-DSA-87 | FIPS 204 | 2592 | 4896 | 4627 | n/a | yes |
| SLH-DSA-SHA2-128s | FIPS 205 | 32 | 64 | 7856 | n/a | no (no library in the project; value from the standard) |
| AES-256-GCM | SP 800-38D | key 32 | nonce 12 | tag 16 | n/a | no (fixed by the standard) |

The values written in the table above were compared with the FIPS 203 and FIPS 204 tables as written out independently in the test file, and with the real output of the libraries. They agree.

**Hybrid blob overhead:** 1088 (ML-KEM-768 ciphertext) + 12 (nonce) + 16 (GCM tag) = **1116 bytes** on top of the message. The receiver's 2400-byte secret key is never hidden in the image.

## NIST IR 8547 (transition dates)

- Status: initial public draft, published 12 November 2024. Secondary sources dated 2026 still describe it as a draft; I have not yet opened the document on csrc.nist.gov myself, so **check the status there before quoting it as final**.
- What the draft proposes: quantum-vulnerable public-key algorithms at the 112-bit security level (RSA-2048, ECC P-256) are deprecated after 2030, and quantum-vulnerable public-key algorithms are disallowed after 2035.
- Use in this project: it supports the Y (migration time) assumption and the Z = 5, 10, 20 range as a planning reference. It is not a prediction of when a quantum computer will exist.

## What this does not show

- Nothing here says anything about the strength of kyber-py or dilithium-py. They are not hardened for production; the report names liboqs-python for that.
- SLH-DSA and AES-GCM sizes were not measured by code in this project.
