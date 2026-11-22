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
| GET `/scans/{id}` (status, progress) | New Scan | row is real (Day 3); status moves on Day 4 |
| GET `/scans/{id}/findings?severity=&file=` | Findings | Day 5 |
| GET `/findings/{id}` | Finding detail | Day 5, filled in Week 2 Day 4 |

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
or `PQC_DATABASE_URL`). Findings still return fixed mock data (`backend/mock_data.py`) until Day 5, but they already require a login.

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
