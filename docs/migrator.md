# The migrator (Week 3)

From findings to patches you can read, choose and apply, without ever touching the uploaded code.

## The flow

1. **Plan (dry run).** `POST /scans/{id}/migrate` (`?dry_run=true` is the default). One item per (file, level) with a unified diff. Nothing is written; a test compares the folder before and after.
2. **Choose.** The Migrate page ticks Level A by default, Level B only if you tick it, Level C cannot be ticked.
3. **Apply.** `POST /scans/{id}/migrate?dry_run=false` with `{"accept": [ids], "run_tests": true}` returns `202` and a migration id. Poll `GET /migrations/{id}`: `applying`, `testing`, `rescanning`, then `done`, `rolled_back` or `failed`.
4. **Result.** The patches went onto a COPY. The copy is scanned again (a new scan of the same project, kind `patched`), so the risk score before and after can be compared, and `GET /migrations/{id}/download` gives the patched ZIP. The upload is never overwritten.
5. **History.** `GET /projects/{id}/scans` lists every scan with its score; the page draws the line.

## Levels

| Level | What | Applied? |
|---|---|---|
| **A** | `hashlib.sha1()` / `md5()` / `hashlib.new("sha1")` to SHA-256, only in a security context. A freshly generated 16-byte AES key used in the same scope to 32 bytes; `AESGCM.generate_key(128)` to 256. Done with libcst: comments and spacing survive, line numbers do not move. | yes |
| **B** | RSA encrypt/decrypt and ECDH / DH key exchange to HybridKEM (X25519 + ML-KEM-768) through a generated `pqc_hybrid.py`. A protocol change: the other side must change too. | yes, if you tick it |
| **C** | Signatures (ML-DSA-65 is not a drop-in: signature 3309 bytes against about 64 for ECDSA P-256, public key 1952 bytes), ECB mode, hard-coded keys, hashes whose use is unclear, hashes left alone as checksums, every non-Python file. | **never** |

### How "security context" is decided (names only, no guessing about behaviour)

`usedforsecurity=False` or a word such as checksum, etag, cache, uuid in the function, class, statement or file name: left alone and listed. A word such as password, token, signature, hmac, salt, cert, session: patched. Neither: **not patched**, listed as "needs a decision". The file path can only argue against patching, never for it.

### What a Level A patch changes outside the code

A SHA-256 digest is 64 hex characters (SHA-1: 40, MD5: 32), so anything that stores or compares the old value must change. A lengthened AES key cannot decrypt data made with the old key; that is why only keys created and used in the same scope are touched.

## Checks and rollback

- **patch_verify.** Level B patches go through `src/patch_verify.py` (the file still parses, only the intended lines changed, the template's encrypt/decrypt or key-agreement round trip runs). A failed check skips that item; if the harness cannot run (missing `kyber-py` / `dilithium-py`), the item is applied and marked "without the equivalence check" in the warnings.
- **Hybrid helper.** The generated `pqc_hybrid.py` uses the same construction as `src/mlkem/hybrid.py`; `tests/test_migrator_hybrid.py` encapsulates with one and decapsulates with the other, both ways.
- **Project tests, with a baseline.** The project's own tests (pytest, else unittest) run on the ORIGINAL first. Only if they pass there can they judge the patch: passing before and failing, timing out or crashing after means **rollback** (the patched copy is deleted, the reason and the test output are shown). No tests, or tests that already fail, means the patch is kept with a warning.

### Read this before you switch the tests on

**Running the project's tests runs the uploaded code.** It is a separate process with a timeout (`PQC_TEST_TIMEOUT`, default 120 s), in a temporary copy, with the environment cut down to what Python needs (no server secrets are passed on). It is NOT a sandbox: there is no network or file-system isolation. Use it for your own projects on your own machine, and set `PQC_RUN_TESTS=0` on any server that takes code from other people.

## Limits (say these in the viva)

- Automatic patching is Python only. Java and JavaScript findings get Level C suggestions.
- It is static analysis. The security-context rule is a name heuristic, so it can be wrong in both directions; that is why the default for unclear cases is "do not patch".
- Level B patches change only the call that the finding points at. Key generation, storage and the network protocol are not rewritten; the notes on each patch say what is left to do.
- ML-KEM here is the educational pure-Python `kyber-py` (not constant-time). Production code should use liboqs, OpenSSL 3.5+ or BouncyCastle.
- Passing tests do not prove a patch is right; they only show it did not break what the tests cover.

## Environment

`pip install -r requirements-backend.txt` installs libcst. If libcst has no build for a very new Python, Level A is switched off with a notice on the Migrate page (B and C still work); use Python 3.12 or 3.13.

## Files

`src/migrator/` (`hash_fix.py`, `aes_fix.py`, `hybrid_helper.py`, `plan.py`, `apply.py`, `test_runner.py`, `flow.py`), `backend/routers/migrate.py`, `backend/migration_runner.py`, `backend/schemas/migrate.py`, the `migrations` table in `backend/models.py`. Frontend: `pages/MigratePage.jsx`, `pages/HistoryPage.jsx`, `components/DiffView.jsx`, `migrate.js`, `diff.js`.
