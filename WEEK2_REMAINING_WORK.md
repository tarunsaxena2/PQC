# PQC Migration Advisor: Week 2 remaining work (Day 1 leftovers to Day 5)

This zip holds ONLY the new and changed files, at their project paths. Copy it over your Week 1 + Week 2 Day 1 copy
(`PQC-Week2.zip`) so the folders merge: 28 new files and 17 files that are replaced by the versions here.
If you edited one of the replaced files since, compare it first (list at the bottom).

## What is in it, per roadmap day

| Day | Website | Engine |
|---|---|---|
| 1 (leftover) | session-expired notice (`auth.jsx`, `LoginPage.jsx`), wider layout | |
| 2 | New Scan page: drag-drop ZIP, progress bar polled every 2 s, failed-scan message (`pages/NewScanPage.jsx`, `poll.js`, upload in `api.js`, demo-mode fake server in `mock.js`) | `refine_python_findings` in `src/finding_filters.py`, switch `ScanOptions.refine_python` (on for the website), regression tests built from every audited row (`tests/test_python_refine.py`) |
| 3 | Findings table: sort, severity and file filter, HNDL filter, colour badges, row click (`pages/FindingsPage.jsx`, `findings.js`, `components/RiskBadge.jsx`) | second precision sample: `tools/week2_precision.py`, `data/labels/precision_python_v2.csv`, `docs/python_precision_v2.md` |
| 4 | Finding detail page with highlighted code and source-to-sink chain (`pages/FindingDetailPage.jsx`, `backend/finding_context.py`, `GET /findings/{id}`) | recall: `data/ground_truth.yaml`, `data/recall_samples/python/`, `tools/week2_recall.py`, `docs/recall_python.md` |
| 5 | loading, empty and error states (`components/StateViews.jsx`), 401 handling, e2e test (`tests/test_e2e_week2.py`) | one consistent numbers table: `README.md`, `docs/metrics.md` (`evaluate.py score` now uses the newer Python sheet), old 40.0% marked as history |

## Numbers (verify them yourself with the commands below)

| Measure | Result |
|---|---|
| Python precision, first sample | 40.0% (12 of 30), 95% interval 25-58% |
| Python precision, second sample (new draws, fixes on) | **80.0% (24 of 30), interval 63-90%**; AI-labelled |
| All-language precision | 74.4% (65-82%), still below the 90% target |
| Python recall, synthetic ground truth (36 usages) | **63.9% (23 of 36)**; 61.1% if the algorithm family must match too |

## Read this before you quote the numbers

- The labels of both precision samples and the recall ground truth were written by an AI (Claude). The report must say so (Day 3 requirement). A person should review `precision_python_v2.csv` before the number is called final; every row has a one-line reason.
- 80.0% depends on the labelling rule (a hash constructor in a table, or a curve definition, counts as real). Read strictly it is 56.7%. Details in `docs/python_precision_v2.md`.
- Two extra fixes (a `def getPrime` line, ML-DSA reported as RSA) were made after the second sample, so 85.7% on that sample is NOT independent. Quote 80.0%.
- The recall ground truth is synthetic and small. The detector was not tuned on it. Misses (JWT `algorithm="RS256"` strings, `hashlib.new("sha1")`, DES/RC4, PyNaCl `SigningKey.generate`, run-time names) are listed in `docs/recall_python.md` as future detector work. While writing it one of my own ground-truth entries was wrong (Fernet is AES-128, so it is not a clean file); I fixed the sample, not the scanner.
- Comments, docstrings and prose strings were already ignored by the engine (`src/py_mask.py`), and the audit found none, so Day 2 "comment/string" needed tests, not new code. Likewise there was no "wrong language" error in the audit; a small guard was added (Python-library rules in non-Python files).
- The audit suggested relabelling two rows as ECC (elliptic-curve arithmetic inside a curve library). I drop them instead: they are curve maths, not a key being made or used.
- The finding "chain" is a same-file guess by position (key made above, key used below). It does not follow variables, and the page says so. It is not data-flow analysis.
- I could not open the React pages in a browser here. They build (`npm run build`) and the helpers, the polling loop and the whole upload, poll, findings, detail flow are tested against the demo-mode fake server (38 tests), but the layout was not looked at by eye. Click through it once with `VITE_USE_MOCK=1 npm run dev` (a ZIP named `*fail*.zip` shows the failed state).

## Run and verify

    pip install -r requirements.txt -r requirements-backend.txt pytest pyyaml
    python -m pytest tests/test_python_refine.py tests/test_api_finding_detail.py tests/test_api_findings.py \
        tests/test_e2e_week2.py tests/test_recall_and_precision_week2.py tests/test_finding_filters.py
    python tools/week2_recall.py              # recall (add --write-doc to rewrite docs/recall_python.md)
    python tools/week2_precision.py score     # precision of both samples
    cd frontend && npm install && npm test && npm run build

Results here: the whole Python suite gave 2140 passed, 3 failed and 8 collection errors. The 3 failures and 8 errors are the same
without my changes (missing qiskit and kyber_py in the test machine: `test_environment`, two Shor tests, the quantum and stego test files).
Frontend: 38 of 38 tests pass, the production build succeeds.
To draw a brand-new precision sample: `python tools/week2_precision.py fetch` (git and internet, about 1 GB), then `sample --seed N`.

## Files replaced (compare if you edited them)

README.md, backend/routers/findings.py, backend/scan_options.py, docs/metrics.md, docs/python_fp_audit.md, evaluate.py,
frontend/README.md, frontend/src/{App.jsx, api.js, auth.jsx, mock.js}, frontend/src/components/Layout.jsx,
frontend/src/pages/{LoginPage.jsx, ProjectsPage.jsx}, src/finding_filters.py, src/scanner.py, tests/test_api_findings.py
(its old assertion that `chain` is empty now expects the Day 4 data).

## Still open for Week 3

Migrate API, libcst transformers, diff viewer, apply and rollback, History, Roadmap, Reports, ML-KEM demo page, Docker. Nothing of those is started.
