## Web app (FastAPI + React)

The website is only the interface; the work is done by the engine in `src/`. The browser never calls the engine directly: React calls the FastAPI backend, and the backend calls the engine.

### Run it

Docker (one command, no setup, no internet after the images are built):

    docker compose up --build

Open http://localhost:8080 for the website, then "Open the app" (http://localhost:8080/app/) and log in with `demo@example.com` / `correct horse`. A finished sample scan is already there. Before any real use, copy `.env.example` to `.env`, set `PQC_SECRET_KEY` to a long random value and set `PQC_SEED=0`.

Without Docker (two terminals, from the repo root):

    python -m venv venv && source venv/bin/activate          # Windows: venv\Scripts\activate
    pip install -r requirements-docker.txt
    uvicorn backend.main:app --reload                         # API at http://127.0.0.1:8000, contract at /docs

    cd frontend && npm ci && npm run dev                      # app at http://localhost:5173
    # the landing page is plain HTML: open frontend/website/index.html (its buttons go to the app at :5173)
    # no backend needed for a look around:  VITE_USE_MOCK=1 npm run dev

### Pages

| Page | What it does | Main endpoint |
|---|---|---|
| Login | sign up, log in | `POST /auth/signup`, `POST /auth/login` |
| **Dashboard (home)** | numbers, one card per project, risk chart, algorithm and severity summaries, top risks, recent scans | `GET /dashboard` |
| Projects | list and create projects | `GET /projects`, `POST /projects` |
| **Stego Lab: Overview** | this machine's ML-KEM back-ends, the features, recent runs | `GET /stego/overview`, `GET /stego/history` |
| **Stego Lab: Hide in audio** | hide a message or file in a WAV with ML-KEM keys; keys, times, downloads | `POST /stego/hide`, `POST /stego/capacity` |
| **Stego Lab: Decrypt and measure** | get it back; quality, bit errors, avalanche, steganalysis, signature, PDF | `POST /stego/decrypt`, `POST /stego/verify` |
| **Stego Lab: Compare 3 audios** | cover, stego and recovered audio: 19 parameters per pair, 5 charts, CSV, PDF | `POST /stego/compare` |
| New Scan | upload a ZIP, progress bar | `POST /projects/{id}/scans`, `GET /scans/{id}` |
| Findings | file, line, algorithm, risk, HNDL flag | `GET /scans/{id}/findings` |
| Finding detail | source-sink chain, snippet, replacement | `GET /findings/{id}` |
| Migrate | dry-run diff, apply, tests, patched ZIP | `POST /scans/{id}/migrate?dry_run=true` |
| History | risk score before and after | `GET /projects/{id}/scans` |
| Roadmap | phases, harvest-now-decrypt-later, NIST timeline | `GET /scans/{id}/roadmap` |
| Reports | CBOM (CycloneDX JSON) and PDF | `GET /scans/{id}/report/cbom`, `/report/pdf` |
| ML-KEM demo | live KeyGen, Encaps, Decaps | `POST /mlkem/demo` |

### Tests

    python -m pytest -q          # engine and API
    cd frontend && npm test      # pages' helpers and the API client against the mock

## Stego Lab (audio steganography with ML-KEM)

The second project, **PQC (ML-KEM) Hybrid Audio Steganography**, is part of this dashboard. Its engine is in `audio_stego/` (copied without changes from https://github.com/tarunsaxena2/PQC-Final, see `audio_stego/README.md` and `SOURCE.json`); the web app wraps it in `/stego/...` endpoints and four pages. It does not use Streamlit.

- **Hide in audio**: pick a sample clip or upload a 16-bit mono WAV (up to 10 MB), type a message or choose a file, choose ML-KEM-512/768/1024, a mode (ML-KEM only, hybrid with X25519, hybrid with simulated QKD) and AES-CBC+HMAC or AES-GCM, and a passphrase of at least 8 characters. You get the stego WAV and the receiver's key files.
- **Decrypt and measure**: the message comes back; the page shows PSNR, SNR, SSIM, MSE, correlation, changed samples, bit error rates, the avalanche test, imperceptibility checks, the time of each stage, the receiver's and sender's keys (fingerprints only), a steganalysis test and, when liboqs is available, the sender's signature. A PDF report is downloadable.
- **Compare 3 audios**: original cover, stego and the recovered hidden audio: 19 computed parameters per pair, five charts, a CSV and a PDF.
- **What is kept**: the files of a run stay in a folder of your own on the server for 30 minutes (`PQC_STEGO_TTL_MIN`) and are then deleted; at most 8 runs per person (`PQC_STEGO_MAX_RUNS`). The passphrase is never written anywhere, and the secret key file is deleted as soon as a decryption has used it. The server does keep the cover audio and the message of a hide for that time so the next pages can measure them.
- **Back-ends**: liboqs is used when installed, then OpenSSL, then a pure-Python fallback; the pages show which, and say when timings are not the project's headline results. Signatures need liboqs.
- **Tests**: `python -m pytest tests/test_api_stego.py audio_stego/tests -q`.

## ML-KEM-768 (educational implementation)

`src/mlkem/` implements ML-KEM (FIPS 203) in pure Python, to show how the algorithm works and to power the migrator's hybrid templates.

Flow (a key-encapsulation mechanism, not an encryption algorithm):

1. **KeyGen**: the receiver makes an encapsulation key `ek` (public) and a decapsulation key `dk` (secret).
2. **Encaps**: the sender takes `ek` and produces a ciphertext `ct` and a 32-byte shared secret `K`. The sender sends `ct`.
3. **Decaps**: the receiver takes `dk` and `ct` and gets the same `K`. A tampered `ct` gives a different, unrelated secret (implicit rejection), not an error.

| Parameter set | Encapsulation key | Decapsulation key | Ciphertext | Shared secret |
|---|---:|---:|---:|---:|
| ML-KEM-512 | 800 | 1632 | 768 | 32 |
| **ML-KEM-768** | **1184** | **2400** | **1088** | 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

Sizes are bytes, asserted in `tests/test_mlkem.py` against FIPS 203 Table 3. Correctness is checked against the official NIST ACVP vectors (`tests/data/acvp/`, from `usnistgov/ACVP-Server`), plus round trips and a cross-check with OpenSSL where available.

Limitations: pure Python and **not constant-time**, so it leaks timing information; it has had no side-channel review; it is **not for production**. Use a vetted library (liboqs, OpenSSL 3.5+, BouncyCastle) for real systems. Hybrid (X25519 + ML-KEM-768) joins both shared secrets with SHA3-256 and adds 32 bytes to the key and the ciphertext.

## Limitations

- **Static analysis only, and not sound.** The scanner reads code; it does not run it. It can miss cryptography built at run time, in other languages' native extensions or in configuration, and it can report code that is not real cryptography. A scan with no findings is not proof of safety.
- **Precision and recall are small-sample numbers.** See `docs/evaluation_numbers.md`, `docs/recall_heldout.md` and `docs/week5_new_rule_review.md`. The Python precision labels were written by an AI and still need a person's review. Every recall ground truth is synthetic and AI-written. On code the rules had not been written for, recall was 23% and then 56% in the two honest measurements (sets v3 and v4); the 90%+ figures are development numbers.
- **Patches are templates.** Level A changes (SHA-1/MD5 to SHA-256, AES-128 to AES-256 where safe) are applied only after the project's own tests pass, and are rolled back if they fail. Level B (hybrid KEM) is a protocol change: both sides must change. Signatures (ECDSA, RSA) are suggestions only, never auto-patched: ML-DSA-65 signatures are about 3309 bytes against about 64 for ECDSA, so it is not a drop-in swap.
- **ML-KEM is educational** (see above). The Stego Lab uses a different implementation (liboqs, OpenSSL or pure Python from the original project), and without liboqs its timings are not headline results and signatures are unavailable.
- **The Stego Lab's steganalysis test can tell some stego files from their covers** (p < 0.05); hiding is measured, not proven undetectable. Its sample clips have no documented licence (see `audio_stego/README.md`).
- **The NIST timeline** on the Roadmap page is marked unverified until each date is checked against its official page.
- **Runs your tests in a subprocess.** The migrator needs the uploaded project's test dependencies to be installed in the backend environment; without them the tests cannot run and the patch is not applied silently.
