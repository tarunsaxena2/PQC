# Python recall on the synthetic ground truth (Week 2, Day 4)

Ground truth: `data/ground_truth.yaml`, written by Claude (AI), not by the scanner authors. Samples: `data/recall_samples/python/`. Scan options: the website's (`backend/scan_options.py`). Reproduce with `python tools/week2_recall.py`.

| Measure | Result |
|---|---|
| Expected usages | 36 |
| Found (same file, within 2 lines) | 33 |
| **Recall** | **91.7%** |
| Recall, also requiring the right algorithm family | 91.7% (33 of 36) |
| Findings in the clean file (`negatives.py`) | 0 (should be 0) |
| All findings in the samples | 39 (extras are not counted against recall) |

## By algorithm

| Family | Found | Expected |
|---|---|---|
| AES | 3 | 3 |
| DES | 1 | 1 |
| DH | 2 | 2 |
| DSA | 1 | 1 |
| ECC | 9 | 9 |
| MD5 | 2 | 3 |
| RC4 | 1 | 1 |
| RSA | 10 | 11 |
| SHA1 | 3 | 4 |
| SHA256 | 1 | 1 |

## Missed

- `hard_cases.py:13` SHA1 (name built at run time)
- `hard_cases.py:17` MD5 (getattr)
- `hard_cases.py:22` RSA keygen (module loaded by name)

## Reading this number

- The samples are small and synthetic, so the number says what the scanner does on known patterns and on a few hard ones. It is not a claim about real projects. Real-repo recall needs hand annotation (`evaluate.py sample`).
- The Week 5 detector rules (`src/py_api_rules.py`) were written after reading this file's misses, so this is a development number, not an unseen-code estimate. For that see `docs/recall_heldout.md` (three later sets, measured before and after each round of rules).
