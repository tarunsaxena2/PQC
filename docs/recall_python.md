# Python recall on the synthetic ground truth (Week 2, Day 4)

Ground truth: `data/ground_truth.yaml`, written by Claude (AI), not by the scanner authors. Samples: `data/recall_samples/python/`. Scan options: the website's (`backend/scan_options.py`). Reproduce with `python tools/week2_recall.py`.

| Measure | Result |
|---|---|
| Expected usages | 36 |
| Found (same file, within 2 lines) | 23 |
| **Recall** | **63.9%** |
| Recall, also requiring the right algorithm family | 61.1% (22 of 36) |
| Findings in the clean file (`negatives.py`) | 0 (should be 0) |
| All findings in the samples | 26 (extras are not counted against recall) |

## By algorithm

| Family | Found | Expected |
|---|---|---|
| AES | 3 | 3 |
| DES | 0 | 1 |
| DH | 2 | 2 |
| DSA | 1 | 1 |
| ECC | 6 | 9 |
| MD5 | 2 | 3 |
| RC4 | 0 | 1 |
| RSA | 6 | 11 |
| SHA1 | 2 | 4 |
| SHA256 | 1 | 1 |

## Missed

- `ec_keys.py:34` ECC keygen
- `ec_keys.py:38` ECC keygen
- `hard_cases.py:13` SHA1 (name built at run time)
- `hard_cases.py:17` MD5 (getattr)
- `hard_cases.py:22` RSA keygen (module loaded by name)
- `hashing.py:15` SHA1
- `jwt_tokens.py:6` RSA sign
- `jwt_tokens.py:10` ECC sign
- `jwt_tokens.py:14` RSA verify
- `rsa_service.py:20` RSA encrypt
- `rsa_service.py:25` RSA sign
- `symmetric.py:17` DES
- `symmetric.py:21` RC4

## Reading this number

- The samples are small and synthetic, so the number says what the scanner does on known patterns and on a few hard ones. It is not a claim about real projects. Real-repo recall needs hand annotation (`evaluate.py sample`).
- The misses are listed so they can become Week 3+ detector work. The detector was not tuned on these samples.
