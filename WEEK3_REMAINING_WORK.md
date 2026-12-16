# PQC Migration Advisor: Week 3 (migrator: diff, apply, rollback, history)

This zip holds ONLY the new and changed files, at their project paths: 22 new files and 14 files that are replaced by the
versions here. Copy it over your Week 1 + Week 2 copy (`PQC-Week2.zip` + `PQC-Week2-Remaining.zip`) so the folders merge.
If you edited one of the replaced files since, compare it first (list at the bottom). Full explanation: `docs/migrator.md`.

## Per roadmap day

| Day | Website | Engine |
|---|---|---|
| 1 | `POST /scans/{id}/migrate` (dry run is the default, returns a unified diff per file with level A/B/C, writes nothing) | libcst transformer SHA-1/MD5/`hashlib.new("sha1")` to SHA-256, security context only (`src/migrator/hash_fix.py`) |
| 2 | Migrate page: colour diff viewer, per-file accept/reject, Level C shown as "suggestion only" (`MigratePage.jsx`, `DiffView.jsx`, `diff.js`) | libcst: fresh 16-byte AES key to 32 bytes; ECB and hard-coded keys flagged, never patched (`aes_fix.py`) |
| 3 | Apply to a COPY, patched ZIP download (`GET /migrations/{id}/download`); the upload is never overwritten | Level B: RSA / ECDH / DH key exchange to HybridKEM (X25519 + ML-KEM-768) via a generated `pqc_hybrid.py`; signatures are suggestion-only with the ML-DSA-65 size numbers (`hybrid_helper.py`, `apply.py`) |
| 4 | Re-scan of the patched copy as a new scan, before/after risk cards | Project tests in a subprocess with a timeout, run on the original first (baseline); rollback when the patch breaks them (`test_runner.py`, `flow.py`, `backend/migration_runner.py`) |
| 5 | History page: risk score of every scan as a line chart (`HistoryPage.jsx`, `GET /projects/{id}/scans`) | 42 new Python tests (success, skip, rollback, API, helper) and `patch_verify.py` in the apply pipeline |

## Verified here

- Python: whole suite 2304 passed. The 3 failures and 6 collection errors are the same without my changes (qiskit is not installed on the test machine).
- New tests: `tests/test_migrator_engine.py` (27), `tests/test_migrator_hybrid.py` (5), `tests/test_api_migrate.py` (10, real scans: dry run writes nothing, risk score falls after Level A, a deliberately breaking patch is rolled back, the upload is untouched). All pass.
- The generated `pqc_hybrid.py` and the repository's own `HybridKEM` (Week 1) decapsulate each other's ciphertexts, both ways.
- Frontend: 64 of 64 `node --test` tests (26 new) and the production build succeed. The Migrate flow, rollback and download are tested against the demo-mode fake server.

## Read this before you demo or quote anything

1. **I could not open the React pages in a browser here.** Click through once: `set VITE_USE_MOCK=1` then `npm run dev`. In demo mode, Level A shows the score falling 71 to 48; ticking the Level B patch with "run my tests" on shows the rollback.
2. **Running the project's tests runs the uploaded code on the server.** It has a timeout, a temporary copy and a stripped environment, but it is not a sandbox. Fine for your own project on your own machine; switch it off (`PQC_RUN_TESTS=0`) anywhere else. The Migrate page says so next to the checkbox.
3. **Check the size numbers against the official NIST documents before they go in the report** (the roadmap's own rule). I wrote them from memory: ML-KEM-768 key 1184 / ciphertext 1088 bytes (FIPS 203), ML-DSA-65 signature 3309 / public key 1952 bytes (FIPS 204), ECDSA P-256 signature about 64 bytes, RSA-2048 public key about 270 bytes (DER), hybrid key 1216 / ciphertext 1120 bytes (this repo's construction).
4. **"Security context" is a name heuristic** (words like password, token, signature versus checksum, etag, cache). It can be wrong either way, so an unclear case is NOT patched and is listed for a person to decide.
5. **Level B changes the call, not the protocol.** It rewrites the one `exchange(...)` or RSA encrypt/decrypt call the finding points at and adds the helper; key generation, storage and what goes over the network stay for you. Both ends of a connection must be migrated. The notes on each patch say so.
6. Automatic patching is Python only (Java and JavaScript findings give Level C suggestions). The ML-KEM inside is the educational `kyber-py`.
7. `pip install -r requirements-backend.txt` now installs `libcst`. If it has no build for your Python (very new versions), Level A switches off with a notice on the page; use Python 3.12 or 3.13.
8. The database gets a new `migrations` table automatically; no existing table changed, so your `pqc_web.db` keeps working.

## Run and verify (Windows CMD)

    pip install -r requirements.txt -r requirements-backend.txt pytest pyyaml
    python -m pytest tests\test_migrator_engine.py tests\test_migrator_hybrid.py tests\test_api_migrate.py tests\test_api_contract.py -q
    uvicorn backend.main:app --reload
    cd frontend
    npm install
    npm test
    npm run dev

## Files replaced (compare if you edited them)

backend/main.py, backend/models.py, backend/schemas/__init__.py, backend/schemas/scan.py, docs/api/openapi.json,
frontend/README.md, frontend/src/{App.jsx, api.js, mock.js, poll.js}, frontend/src/pages/{FindingsPage.jsx, ProjectsPage.jsx},
requirements-backend.txt, tests/conftest.py (it also points the migration background task at the test database).

## Still open for Week 4

Roadmap page (NIST timeline), evaluation charts, CBOM and PDF report downloads, ML-KEM demo endpoint and page, Docker compose, final report and demo rehearsal.
