# API contract (frozen Week 1, Day 1)

Live and interactive: run `uvicorn backend.main:app --reload`, open `http://localhost:8000/docs`.
Machine-readable copy: `docs/api/openapi.json` (made by `python -m backend.export_contract`).

The React pages are built against this. Adding an optional field is fine.
Removing or renaming one needs a test update and a note in the commit.

## Finding (the six frozen fields)

| Field | Type | Comes from the engine |
|---|---|---|
| file | str | `file` (relative path, forward slashes) |
| line | int >= 1 | `line` |
| algo | str | `primitive` (RSA, ECC, AES, SHA, ...) |
| risk | float 0-100 | `risk.score_finding(...)["score"]` |
| hndl_flag | bool | true when the risk model's H term is above 0 (Shor-broken public-key confidentiality; signatures and hashes are false) |
| rule_id | str | `pattern_id` |

Also present: `id`, `scan_id`, `severity` (Critical / High / Medium / Low, bands from `src/risk.py`)
and optional `language`, `usage_purpose`, `confidence`, `key_size`, `key_size_source`, `flags`, `snippet`.
The mapping lives in one place: `backend/engine_adapter.py`.

## Endpoints

| Method and path | Page | Real from |
|---|---|---|
| POST `/auth/signup`, `/auth/login`, GET `/auth/me` | Login | Day 2 (done) |
| GET, POST `/projects` | Projects | Day 2 (done) |
| POST `/projects/{id}/scans` (ZIP upload) | New Scan | Day 3 (done) |
| GET `/scans/{id}` (status, progress) | New Scan | Day 4 (done) |
| GET `/scans/{id}/findings?severity=&file=` | Findings | Day 5 (done) |
| GET `/findings/{id}` | Finding detail | Day 5 (done); `chain` and `context` are filled in Week 2 Day 4 |

Scan status: `queued`, `running`, `done`, `failed`. Later endpoints (migrate, history, roadmap,
reports, ML-KEM demo) are added in Weeks 3-4 with their own schemas.

## Authentication (Day 2)

- `POST /auth/signup` with `{email, password}` (password 8 to 72 bytes) returns the user. A taken email gives 409.
- `POST /auth/login` returns `{access_token, token_type: "bearer"}`. A wrong email or a wrong password both give the same 401.
- Every other endpoint needs the header `Authorization: Bearer <access_token>`. Missing, malformed, expired or forged tokens give 401, and the frontend logs the user out on a 401.
- Tokens are JWT (HS256) and last 60 minutes by default (`PQC_TOKEN_MINUTES`). Set `PQC_SECRET_KEY` in any real deployment.
- Passwords are stored as bcrypt hashes. Users see only their own projects.

## Data

`/projects`, `/auth/*`, the upload and `GET /scans/{id}` use the database (`backend/models.py`: users, projects, scans, findings; SQLite file `pqc_web.db`,
or `PQC_DATABASE_URL`). Findings are stored by the background scan (Day 4) and served from the database (Day 5).

## ZIP upload (Day 3)

`POST /projects/{project_id}/scans` takes a multipart form with one field, `file` (the zip). It returns `202` and the new scan
(`status: "queued"`, `progress: 0`). The code is extracted to `backend/uploads/scan_<id>/src/` (`PQC_UPLOAD_DIR` changes the root).
It is only ever read, never run. The server path is not part of the response.

| Status | When |
|---|---|
| 202 | accepted, scan row created |
| 400 | not a zip, empty, encrypted, zip-slip (`../`, absolute path, drive letter), symlink, zip bomb, or too many files. The `detail` text is safe to show. A rejected upload leaves no scan row and no files. |
| 401 | missing or invalid token |
| 404 | the project does not exist or belongs to someone else |
| 413 | larger than the limit (50 MB, `PQC_MAX_UPLOAD_MB`). Refused from the `Content-Length` header before the body is read, and again by counting the real bytes. |
| 422 | no `file` field |

The checks are the engine's `safe_extract_zip` (`src/ingest.py`), shared with the Streamlit app. `GET /scans/{id}` returns the scan only to its owner.

## Background scan (Day 4)

After the upload returns `202`, the scan runs as a background task (`backend/scan_runner.py`). Poll `GET /scans/{id}` every 2 seconds.

| status | progress | meaning |
|---|---|---|
| `queued` | 0 | uploaded, waiting |
| `running` | 5 to 80 | the engine is scanning |
| `done` | 100 | finished. `total_findings` and `risk_score` (0-100) are set. `warning` is set if the scan hit the 60-second limit and the results are partial. |
| `failed` | as reached | `error` holds a short message to show the user |

`risk_score` is one number per scan: 0.7 x the worst finding + 0.3 x the average finding, with the weights read from
`data/risk_weights.json` (the engine's project rule). A scan with no findings scores 0.0. Findings are saved to the database in the same step.

The extracted code stays on disk after the scan, because the migrate step (Week 3) needs the original files.
The scan runs inside the web server process. If the server restarts while a scan is queued or running, that scan is marked
`failed` ("The server restarted...") at the next start instead of staying `running` forever.

## Findings (Day 5)

`GET /scans/{id}/findings` returns `{items, total}`, riskiest first (then file, then line). It is empty until the scan is `done`.
Optional filters, which can be combined: `severity` (`Critical`, `High`, `Medium`, `Low`; anything else is 422) and `file`
(a case-insensitive substring of the path; `%` and `_` mean themselves). A scan that is not yours is 404.

`GET /findings/{id}` returns the finding plus `recommendation`, the engine's replacement advice for it (for example
"ML-KEM (encryption/key exchange), ML-DSA (signatures)"). `chain` is `[]` and `context` is `null` until Week 2, Day 4.
A finding that is not yours is 404.

Run `python tools/week1_checkpoint.py` against a running server to check this whole flow end to end.

## Scan filters (Week 2, Day 1)

The web scan skips two kinds of noise that the false-positive audit found (`docs/python_fp_audit.md`):

- **Test folders**: `tests`, `test`, `__tests__`, `fixtures`, `mocks`, `__mocks__`, `testdata` (any case, any depth, any language). A file whose
  *name* starts with `test_` in a normal folder is still scanned.
- **Python import lines**: a Python line that only imports a module is not a finding. The real use (`RSA.generate(...)`) still is. A line that
  also does something (`import os; key = RSA.generate(2048)`) keeps its findings. Java and JavaScript are not affected.

Both are ON for the web scan and OFF in the engine's own defaults, so Streamlit, `evaluate.py` and all existing tests give the same results as before.
Set `PQC_SKIP_TEST_DIRS=0` or `PQC_SKIP_PYTHON_IMPORTS=0` before starting the server to turn one off (`backend/scan_options.py`).
On the demo repo this removes the one import line, so a web scan finds 8 findings (the engine alone finds 9) and the project score is 68.7.
