# PQC Migration Advisor

Find the cryptography in a codebase that a quantum computer will break, rank it by risk, and get a post-quantum replacement with a patch you can review.

*Final-year B.Tech CSE project, Hindustan College of Science and Technology, Mathura (AKTU).*

![Tests](https://img.shields.io/badge/tests-1521_passed-22C55E)
![Languages](https://img.shields.io/badge/scans-Python_%7C_Java_%7C_JavaScript%2FTypeScript-2196F3)
![App](https://img.shields.io/badge/app-Streamlit-FF4B4B)

**Run it:** the app is not deployed to a public URL. It runs offline on your own machine with `docker compose up --build` (see "Web app" below), or `streamlit run streamlit_app.py` for the original Streamlit interface.

---

## What it does

Public-key cryptography (RSA, ECC, DSA, Diffie-Hellman) is broken by Shor's algorithm on a large quantum computer. Data encrypted today can be recorded now and decrypted later ("harvest now, decrypt later"). Symmetric ciphers and hashes are only weakened by Grover's algorithm. You cannot migrate what you cannot find, so this tool does five things:

| Step | Question it answers | Main modules |
|:--|:--|:--|
| **Detect** | Where does this code use cryptography, for what purpose, with what key size? | `scanner.py`, `ast_detector.py`, `java_detector.py`, `js_detector.py`, `const_resolver.py`, `purpose.py`, `flags.py`, `callgraph.py` |
| **Map** | Which quantum algorithm threatens each finding? | `quantum_mapper.py` |
| **Score** | Which findings should be fixed first? | `risk.py` |
| **Recommend and patch** | What replaces it, and what does the changed code look like? | `recommend.py`, `patcher.py`, `patch_templates_*.py`, `patch_verify.py` |
| **Report** | Can I hand this to a manager or a compliance tool? | `cbom.py`, `exports.py` |

Everything runs in a Streamlit website (`streamlit_app.py`): scan a GitHub URL, a zip, a pasted snippet or the bundled demo repo.

## Pipeline

```mermaid
flowchart LR
    A[Source code<br/>GitHub URL / zip / snippet] --> B[Detect<br/>Python AST + regex<br/>Java JCA, JS crypto]
    B --> C[Map<br/>Shor / Grover / classical]
    C --> D[Risk score 0-100<br/>+ Mosca urgency]
    D --> E[Recommendation<br/>purpose-aware]
    E --> F[Patch + verify]
    D --> G[CBOM + exports<br/>CSV, JSON, CycloneDX, PDF]
    F --> H[Streamlit app]
    G --> H
```

## Detection

| Language | How | Key sizes |
|:--|:--|:--|
| Python | AST (import aliases, call arguments) with regex fallback when parsing fails | literals, resolved constants, defaults, simple arithmetic |
| Java | JCA calls: `KeyPairGenerator`, `Cipher` transformations, `Signature`, `KeyAgreement`, `MessageDigest`, `KeyGenerator` | `initialize(n)`, named curves, `static final` constants, also across files |
| JavaScript / TypeScript | Node `crypto`, WebCrypto, jsonwebtoken, node-forge | `modulusLength`, named curves, `const` values |

Each finding carries `key_size` and `key_size_source` (`literal`, `resolved_constant`, `inferred`, `unknown`). A size that cannot be resolved is shown as unknown, never guessed. Findings also get a `usage_purpose` (encrypt, decrypt, sign, verify, key-agreement, hash, keygen), flags (no padding, PKCS#1 v1.5, ECB, hardcoded key or IV, weak RNG, SHA-1/MD5, small key) and a list of callers when the crypto sits in a wrapper.

## Risk score

Every finding gets a score from 0 to 100 (`src/risk.py`). All terms are between 0 and 1:

```
raw   = 0.40*Q + 0.25*C + 0.15*H + 0.10*E + 0.10*S*max(Q, C)
score = 100 * raw
```

| Term | Meaning |
|:--|:--|
| **Q** quantum | Algorithm exposure (Shor = 1.0, Grover on AES-128 = 0.4, AES-256 = 0.15) times a log-scaled qubit-cost factor, times 0.85 for signatures |
| **C** classical weakness | Flags such as no padding, ECB, small key, weak hash, combined as `1 - prod(1 - w)`. Classically broken findings are floored at 70, and keys small enough to break today at 80 |
| **H** harvest-now-decrypt-later | Mosca: `margin = shelf_life + migration_time - years_to_CRQC`, `H = clamp(0.5 + margin/20)`. Applies to public-key confidentiality only; signatures get 0 |
| **E** exposure | Path heuristic and number of callers, blended with the exposure you state |
| **S** sensitivity | Chosen by you in the sidebar |

Bands: 80+ Critical, 60+ High, 35+ Medium, below that Low. The assumptions you can change (sensitivity, shelf life, migration time, years until a quantum computer, exposure) are in the website sidebar. "Years until a quantum computer" is an assumption, not a forecast. Raising sensitivity never lowers a score (tested).

## Recommendations

The replacement depends on what the code does with the primitive:

| Use | Recommendation |
|:--|:--|
| Key exchange or encryption (RSA, ECDH, DH) | ML-KEM-768 (FIPS 203), with AES-256-GCM for the data |
| Signatures (RSA, ECDSA, DSA) | ML-DSA-65 (FIPS 204). For long-lived or firmware signatures, SLH-DSA (FIPS 205) is offered as an option at recommendation level |
| AES-128 | AES-256 |
| SHA-1, MD5 | SHA-256 or SHA3-256 |

A signature is never given ML-KEM. When the purpose cannot be determined the finding is treated as confidentiality, the conservative choice for harvest-now-decrypt-later.

## Patches

Patches are made on text only and never applied to your repository. Templates exist for Python, Java and JavaScript.

| Language | Library used in the patch | Verification |
|:--|:--|:--|
| Python | `kyber-py`, `dilithium-py`, PyCryptodome / `cryptography` | **Executed**: the round trip runs in a subprocess (encrypt then decrypt matches, a signature verifies and a changed message does not, both KEM sides derive the same secret) |
| Java | BouncyCastle PQC | **Syntax-verified** with `javac`; executed only if a JDK with BouncyCastle is installed |
| JavaScript | `@noble/post-quantum` | **Syntax-verified** with `node --check`; executed only if the package is installed |

`kyber-py` and `dilithium-py` are educational pure-Python implementations, chosen because they install anywhere and can be executed in a test. **For production use a vetted library: liboqs, OpenSSL 3.5+ or BouncyCastle.** Verification shows the template is internally consistent. It does not prove your application still works: run your own tests.

Patch benchmark (`python src/patch_verify.py --json outputs/patch_benchmark.json`): 42 of 42 cases passed, 0 skipped (100%, target 90%). 28 were executed (26 Python, 2 JavaScript) and 14 were syntax-verified only (9 Java, 5 JavaScript). The cases are the project's own before/after template snippets, not arbitrary code from other repositories.

## Exports

CSV (ranked findings and CBOM), JSON (CBOM, validated against `schemas/cbom.schema.json`), CycloneDX 1.6 CBOM, and a PDF manager report with a summary, the top ten risks and a phased roadmap.

## Website and safety

Pages: Scan, Findings, CBOM, Risk Roadmap, Migration Patches, Shor's Demo and Qubit Calculator, About and Limits.

- Uploaded code is only read as text and never executed.
- Zips are checked for zip-slip, absolute paths, symlinks and zip bombs. Limits: 50 MB download, 20,000 files, 200 MB unzipped, files over 1 MB skipped.
- One scan stops after 60 seconds and returns partial results with a clear message.
- GitHub repositories must be public `github.com` URLs.
- **Optional AI second opinion (off by default):** for medium and low confidence findings, a Claude model is asked whether the line is really cryptography. It is zero-shot prompting, not a fine-tuned model. The flagged line and its context are sent to the Claude API after secrets are cut out, so use it only for code you may share. The answer is advisory and never changes a finding, score or patch. Needs `ANTHROPIC_API_KEY` in Streamlit secrets or the environment.

## Quick start

Requires Python 3.10+ (Python 3.12 is recommended for deployment). Node.js and a JDK are optional and only used to check JavaScript and Java patches.

```bash
python -m venv venv
venv\Scripts\activate            # Windows
# source venv/bin/activate       # Linux / macOS
pip install -r requirements-dev.txt     # app + test tools; the website alone needs requirements.txt

streamlit run streamlit_app.py          # the website
python -m pytest -q                     # all tests
python run_pipeline.py                  # the original two-project pipeline (needs the submodules)
```

Scan from the command line:

```bash
python src/scanner.py path/to/repo --out findings.json
```

Shor's demo (simulator, toy sizes):

```bash
python notebook/shors_demo.py --case 15      # 15 = 3 x 5
python notebook/shors_demo.py --case 21      # 21 = 3 x 7
```

<details>
<summary>Deploy on Streamlit Community Cloud</summary>

1. Push the repo to GitHub.
2. Open <https://share.streamlit.io>, choose **New app**, the repo, branch `main`, main file `streamlit_app.py`.
3. Under *Advanced settings* choose Python 3.12.
4. Deploy. The first build installs `requirements.txt` (Qiskit makes it take a few minutes). Free apps sleep when idle, so the first visit afterwards is a cold start. The Shor's page falls back to `data/demo_results.json` if Qiskit is unavailable.

The app needs no secrets (only the optional AI second opinion does) and no submodules: "Try demo repo" scans the bundled `demo/sample_repo`.
</details>

## Evaluation

The proposal sets targets: 20+ repos in 3 languages, over 90% precision against ground truth, and over 90% patch functional correctness. They are measured with `evaluate.py` on a corpus pinned to commit SHAs (`data/corpus.json`). Precision comes from findings labelled by people who did not write the patterns, and recall from repos annotated by hand. The precision sample leaves out test, benchmark and fixture code and files of another language (`is_sampleable` in `evaluate.py`); those findings are still scanned and counted in `docs/evaluation.md`.

```bash
python evaluate.py check      # corpus rules
python evaluate.py pin        # fill commit SHAs (git + internet), then commit corpus.json
python evaluate.py fetch      # shallow clones into data/corpus/ (git-ignored)
python evaluate.py run        # scan everything -> docs/evaluation.md
python evaluate.py classify   # size_class from measured LOC
python evaluate.py web        # the web_flow repos through the website's GitHub flow
python evaluate.py sample     # labelling sheets -> data/labels/
python evaluate.py score      # precision and recall from the filled sheets -> docs/metrics.md
```

| Measure | Result | Target |
|:--|:--|:--|
| Repos scanned (Python / Java / JS) | 8 / 6 / 6 (20 repos, 3,178,660 LOC, 3,499 findings) | 20+ in 3 languages |
| Precision, all languages (95% interval) | 74.4% (65-82%), Python from the second sample, AI-labelled | over 90% |
| Precision per language (Python / Java / JS) | 80.0% (63-90%) / 86.7% (70-95%) / 56.7% (39-73%); Python was 40.0% before the Week 2 fixes, see [`docs/python_precision_v2.md`](docs/python_precision_v2.md) | over 90% |
| Recall on hand-annotated repos | not measured: no repository was hand-annotated (0 annotated usages in [`docs/metrics.md`](docs/metrics.md)); the synthetic sets below are the only recall numbers | not promised in the proposal |
| Recall on synthetic Python ground truth (AI-written) | 91.7% (33 of 36) on set v1, a development set; 23% and 56% the first time sets v3 and v4 met rules written without them, see [`docs/recall_heldout.md`](docs/recall_heldout.md) and [`docs/recall_python.md`](docs/recall_python.md) | not promised in the proposal |
| Patch functional correctness (Python, executed) | 100% (26 of 26 executed Python cases) | over 90% |
| AI second opinion: precision before and after | not measured: the step is optional and off by default, and no labelled before/after sample was made | report as measured |

The scan table (repo, language, LOC, scan time, findings) is in [`docs/evaluation.md`](docs/evaluation.md) and the full write-up in [`docs/final_report.md`](docs/final_report.md). With about 30 labels per language the intervals are wide, and that is stated next to every number.

## Limits

- Detection is pattern and syntax based. Obfuscated, generated or dynamically loaded cryptography is missed. **An algorithm chosen at run time (a variable passed to `getInstance`, or a name stored in a constructor or enum) is not guessed**, so JWT-style libraries that select the algorithm dynamically can produce few or no findings. Libraries that implement their own cipher without calling a crypto API are not detected either.
- A key size that cannot be resolved from the code is reported as unknown.
- Shor's demo runs on a simulator at toy sizes (N = 15, 21). It does not break real keys.
- Qubit counts are logical qubits (2n + 3). Physical qubits after error correction are far higher.
- ECC and DH/DSA qubit formulas are estimates (see `src/risk.py`); verify them before quoting.
- Java and JavaScript patches are syntax-verified, not executed, unless the optional tools are installed.
- The patch libraries for Python are educational, not production grade.
- Scans larger than about 150,000 lines of code can hit the 60-second limit and return partial results.
- The risk score ranks findings under assumptions you can change. It is a prioritisation aid, not a measurement of exploitability.

## Project layout

```text
streamlit_app.py            website entry point
evaluate.py                 corpus evaluation and independent metrics
src/
  scanner.py                scan(), detector registry, CLI
  ast_detector.py           Python AST detector       const_resolver.py   constant propagation
  java_detector.py          Java detector             js_detector.py      JavaScript / TypeScript detector
  key_size.py               key size extraction       purpose.py          usage_purpose tagging
  flags.py                  edge-case flags           callgraph.py        wrapper callers
  quantum_mapper.py         Shor / Grover mapping     recommend.py        purpose-aware recommendation
  risk.py                   composite risk score      cbom.py             CBOM + schema validation
  patcher.py, patch_*.py    patch generation, templates, verification, benchmark
  ingest.py                 safe zip / GitHub ingestion
  scan_service.py           scan orchestration        exports.py          CSV, CycloneDX, PDF
  llm_triage.py             optional AI second opinion
  pqcweb/                   Streamlit pages
notebook/                   Shor's demo, qubit estimator, migration demo
schemas/                    CBOM JSON schema
tests/                      unit, fixture, acceptance tests (tests/lang_fixtures/)
data/                       corpus.json, labelling sheets, demo results
demo/sample_repo/           bundled Python + Java + JavaScript demo
docs/                       reports
```

## Team

| Member | Role |
|:--|:--|
| Tarun Saxena | Detection engine lead, repository owner |
| Vaibhav Gautam | Edge-case and vulnerability detection |
| Uday Pratap Singh | Migration advisor and reporting |
| Yatharth Raghuvanshi | Risk scoring and ML (qubit estimates, Shor's demo) |

## References

- Shor, P. W. (1997). Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer. *SIAM J. Comput.* 26(5).
- Grover, L. K. (1996). A fast quantum mechanical algorithm for database search. *STOC*.
- Beauregard, S. (2003). Circuit for Shor's algorithm using 2n+3 qubits. *Quantum Information & Computation* 3(2).
- Gidney, C. and Ekera, M. (2021). How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits. *Quantum* 5, 433.
- Mosca, M. (2018). Cybersecurity in an era with quantum computers: will we be ready? *IEEE Security & Privacy* 16(5).
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), 2024.
- CycloneDX 1.6 specification (Cryptography Bill of Materials).

<!-- web-app:start -->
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
<!-- web-app:end -->
