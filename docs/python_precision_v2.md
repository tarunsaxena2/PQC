# Python precision, second sample (Week 2, Day 3)

The first Python sample (`data/labels/precision_python.csv`) gave **40.0%** (12 of 30 real, 95% interval 25-58%).
`docs/python_fp_audit.md` explained the 18 wrong findings, and Week 2 Days 1-2 fixed them (`src/finding_filters.py`,
`ScanOptions.skip_test_dirs`, `skip_python_imports`, `refine_python`). This is the same measurement again, on a new sample.

## Result

| Sample | Real | Judged | Precision | 95% interval |
|---|---:|---:|---:|---|
| First (before the fixes) | 12 of 30 | 30 | 40.0% | 25-58% |
| **Second (after the fixes)** | **24 of 30** | 30 | **80.0%** | **63-90%** |

80.0% is the number to quote, always with its interval. It is below the 90% target in the plan.

## Method (the same as the first sample)

- Corpus: the 7 pinned Python repos of `data/corpus.json` (pyjwt, python-rsa, python-ecdsa, pynacl, paramiko, certbot, pycryptodome). CPython is left out here only because it is a very large clone; it was part of the first sample's corpus.
- Scan: the website's options (`backend/scan_options.py`): test folders skipped, import-only lines skipped, audit-based rule fixes on.
- Test, benchmark and fixture code is not sampled; the sample is drawn round-robin over the repos (`evaluate.sample_findings`), seed 7.
- **New:** no (repo, file, line) of the first sample can be drawn again, so the two samples are independent (a test checks this).
- Labelling rule from `data/labels/LABELLING_GUIDE.md`; the rows that decide close calls are the same as in the first sample: a hash constructor named in a table counts as real (the hash is used), a type check or an import does not, and a curve object or curve choice used to build a key counts as real.
- Reproduce: `python tools/week2_precision.py fetch && python tools/week2_precision.py sample` (draws a fresh sheet), `python tools/week2_precision.py score`.

## Who labelled: disclose this in the report

**All 30 labels were written by an AI (Claude), not by a person** (`labeler` column). The first sample was labelled the same way. The labels are written down with a reason in the `notes` column so a person can check them quickly. Until a person has reviewed the sheet, say "AI-labelled" next to the number. The `purpose_correct` column was not filled in this sample (the sheet has no purpose column to check it against), so purpose accuracy is not measured here.

## The 6 wrong findings (20% of the sample)

| Id | Where | What it is | Status |
|---|---|---|---|
| PY2-015 | pycryptodome `Util/number.py:138` | `def getPrime(...)`: a definition line, not a use | fixed after the sample (`RSA-MANUAL-*` definition lines dropped) |
| PY2-029 | pycryptodome `PublicKey/MLDSA.py:209` | `mldsa_keypair(...)` reported as RSA; ML-DSA is post-quantum | fixed after the sample |
| PY2-019 | pyjwt `algorithms.py:950` | key class inside a `Union[...]` type annotation | open |
| PY2-028 | certbot `acme/crypto_util.py:83` | key class inside a type alias | open |
| PY2-007 | certbot `cli/__init__.py:326` | curve name in a CLI `choices` list | open |
| PY2-025 | python-ecdsa `curves.py:27` | curve name in an `__all__` list | open |

The two fixes were made after the measurement, so replaying this sample with them gives 24 of 28 = 85.7% (interval 69-94%). That is **not** an independent number, because the fixes were written by looking at these rows. Quote 80.0%. The four open rows are a new category (type annotations and name lists) for a later fix.

## How strict you read "real" matters

Counting a hash constructor in a lookup table (4 rows) and a curve in a curve definition (3 rows) as "not a use" would give 17 of 30 = **56.7%** (interval 39-73%). The 80.0% depends on the labelling rule above, which is the same rule as the first sample. Say which rule you used if asked in the viva.

## What the two numbers do and do not show

- The fixes worked on what the audit found: no import-only line, no `isinstance` check, no `pow` or `65537` lookalike and no libsodium mislabel is among the 6 wrong rows. Two of the 6 are close cousins of audited errors (a helper's definition line, a wrong-primitive wrapper call) and four are a new construct (type annotations and name lists).
- 30 labels per sample are few: the two intervals do not overlap (25-58% vs 63-90%), but one sample can still be lucky, and the labeller is an AI.
- Pooled with the Java and JavaScript samples the all-language precision is 74.4% (65-82%), still below 90% (`docs/metrics.md`).
