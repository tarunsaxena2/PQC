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
| POST `/auth/signup`, `/auth/login` | Login | Day 2 |
| GET, POST `/projects` | Projects | Day 2-3 |
| POST `/projects/{id}/scans` (ZIP upload) | New Scan | Day 3 |
| GET `/scans/{id}` (status, progress) | New Scan | Day 4 |
| GET `/scans/{id}/findings?severity=&file=` | Findings | Day 5 |
| GET `/findings/{id}` | Finding detail | Day 5, filled in Week 2 Day 4 |

Scan status: `queued`, `running`, `done`, `failed`. Later endpoints (migrate, history, roadmap,
reports, ML-KEM demo) are added in Weeks 3-4 with their own schemas.

On Day 1 every endpoint returns fixed mock data (`backend/mock_data.py`) so the frontend can start.
