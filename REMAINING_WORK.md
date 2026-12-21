# Remaining work, Week 1 to Week 4 (what this zip adds and what is still yours)

Checked against the PQC-main.zip you sent and the single-member roadmap PDF.

## What this zip adds

| Week | Gap in your repo | Added here |
|---|---|---|
| 1 | NIST ACVP vectors missing, so the ACVP tests were skipped | the official vectors from `usnistgov/ACVP-Server` in `tests/data/acvp/`; both ACVP tests now run and pass |
| 1 | README had no ML-KEM-768 flow, sizes or limitations | `docs/web_app_readme_sections.md` + `tools/apply_readme_sections.py` (you run it; it never overwrites the rest of the README) |
| 1 | CI did not run the frontend | `.github/workflows/test.yml` (frontend `npm test` and `npm run build`, ML-KEM step) |
| 4, Day 1 | Roadmap endpoint and page | `GET /scans/{id}/roadmap`, `RoadmapPage.jsx`: phases, Mosca check with editable X/Y/Z, top 10, NIST timeline (flagged unverified) |
| 4, Day 1 | Evaluation charts | `tools/web_evaluation_charts.py` -> `docs/charts/*.png` and `docs/evaluation_numbers.md`, all numbers read from the repo's own files |
| 4, Day 2 | CBOM and PDF endpoints, ML-KEM demo endpoint and page | `/scans/{id}/report/cbom`, `/report/pdf`, `POST /mlkem/demo`, `ReportsPage.jsx`, `MlkemPage.jsx` |
| 4, Day 3 | Docker, seed data | `Dockerfile`, `frontend/Dockerfile`, `frontend/nginx.conf`, `docker-compose.yml`, `backend/seed.py` (demo account + sample scan) |
| 4, Day 3-4 | Report chapters, limitations | `docs/report_chapters_web.md`, Limitations in the README sections |
| 4, Day 5 | Demo script, viva Q&A, rehearsal list | `docs/demo_script_web.md`, `docs/viva_questions.md`, `docs/rehearsal_checklist_web.md` |

Test results here: 220 backend tests pass (ML-KEM, hybrid, migrator, all API tests, including 14 new Week 4 API tests and 7 new tool tests); frontend `npm test` 71 passed (7 new) and `npm run build` succeeds. The backend also passes in a clean virtualenv built from `requirements-docker.txt`. The seed script and a live uvicorn server were exercised with curl (login, roadmap, both reports, ML-KEM demo).

## Not verified here (do these yourself)

1. **Docker was not built.** There is no Docker in my sandbox. The files are consistent with each other (a test checks the service names, ports and entrypoint) but `docker compose up --build` has to be run once on your machine.
2. **React pages: now checked in a real browser (Chromium via Playwright).** Both with the mock API and against the real backend with the seeded demo account: login, projects, upload and scan, findings, finding detail, migrate dry run, history, roadmap (Recalculate), reports (PDF and CBOM downloads, both valid), ML-KEM demo, and the landing page on desktop and mobile. No console errors. Screenshots of all of them are in `docs/screenshots/` (made by `tools/take_screenshots.py`, which you can re-run). Still not done: Apply with tests and rollback in the browser, and the pages on a phone-sized screen other than the landing page.
3. **NIST dates and sizes.** I could not reach the NIST site. The timeline in `backend/nist_timeline.py` is marked `verified: False` and the page says so. Work through `docs/nist_verification_checklist.md`, then flip each entry.
4. **Precision labels are AI-written** (`labeler` = Claude (AI)). Review the 30 rows of `data/labels/precision_python_v2.csv` yourself before quoting 80.0% as final. The recall ground truth is synthetic.
5. **Timed rehearsals** on a second laptop (`docs/rehearsal_checklist_web.md`). The screenshots for the report are already in `docs/screenshots/`; retake them with `tools/take_screenshots.py` if you change the look.

## Stego Lab: the second project, merged (this zip)

The teacher's project **PQC (ML-KEM) Hybrid Audio Steganography** (https://github.com/tarunsaxena2/PQC-Final, commit f2a6daa) is now part of the dashboard as the **Stego Lab**, with no Streamlit.

| Part | Where |
|---|---|
| The engine, unchanged (checked byte for byte against the source commit) | `audio_stego/` (`README.md`, `SOURCE.json`) |
| API | `backend/routers/stego.py`, `backend/stego_service.py`, `backend/stego_compare.py`; table `stego_runs` |
| Pages | sidebar group "Stego Lab": Overview, Hide in audio, Decrypt and measure, Compare 3 audios (`frontend/src/pages/Stego*.jsx`) |
| Home dashboard | a Stego Lab band with your counts and measurements (`GET /dashboard` now has a `stego` block) |
| Landing page | product row, three technology cards, FAQ entry |
| Tests | `tests/test_api_stego.py` (28, real engine), `tests/test_audio_stego_source.py`, `audio_stego/tests` (the project's own, 50), `frontend/src/stego.test.js` |

Every feature of the original Streamlit dashboard is there: the four pages' inputs and results (keys and passphrase, all three modes and three ML-KEM levels, AES-CBC+HMAC or GCM, text or file or image, capacity check, downloads, sender keys, time of each stage, 12 measured parameters, avalanche test, imperceptibility checks, QBER simulation, steganalysis with its histogram, signature check, PDF report, compare with 19 parameters per pair, five charts, CSV and PDF). The Streamlit user interface files were not copied.

About "Streamlit hata dena": the new work depends on no Streamlit. The older PQC Streamlit app (`streamlit_app.py`, `src/pqcweb/`) was **not** removed: it is the original project and about 2,000 of its tests depend on it. Say so if you want it removed too.

**To check yourself**
1. The sample clips have no documented licence upstream (`audio_stego/audio/carriers/sources.csv` is empty): fill it in before publishing.
2. liboqs: not installed in my sandbox, so signing (ML-DSA-65) is tested only with its calls replaced. On your Windows machine with liboqs, hide a message and check the Signature tab.
3. The pages are checked in a real browser with the pure-Python back-end only.
4. Files of a run stay on the server for 30 minutes: change `PQC_STEGO_TTL_MIN` if needed.

## Website in the ColdTrust style (this zip)

Same structure and styling system as the ColdTrust site, rebuilt for this project:

| Part | Where |
|---|---|
| Landing page: sticky header with dropdowns, hero carousel, stats, product rows, technology cards, team, resources, contact, footer | `frontend/website/index.html` (one file, CSS inline, like ColdTrust) and `frontend/website/images/` (the four team photos from ColdTrust) |
| The app in the same look | `frontend/tailwind.config.js` (same palette: navy, teal, gold; Mukta font), `src/components/Layout.jsx` (sticky header, footer), `src/pages/LoginPage.jsx` (gradient login card), `index.html`, `src/index.css` |
| Served together | `frontend/Dockerfile` and `nginx.conf`: landing at http://localhost:8080/, app at http://localhost:8080/app/ (`VITE_BASE=/app/`; the dev server still uses `/`) |

Look (second version): light, colourful and modern: soft colour blobs on a light background, indigo-violet-pink gradients, glass header, animated hero with floating product cards, scrolling algorithm strip, count-up stats, a four-step "how it works", light code windows, gradient-ring cards, FAQ accordion and a call-to-action band. The animations stop with `prefers-reduced-motion`, and the content shows without JavaScript. The React app uses the same fonts, colours and header (`tailwind.config.js`, `src/index.css`, `Layout.jsx`, `LoginPage.jsx`). To change the colours, edit the `:root{...}` block of `frontend/website/index.html` and the `--grad` line in `frontend/src/index.css`.

Things to check or edit: the team roles for Vaibhav, Uday and Yatharth are placeholders ("Project team": edit them in `index.html`); the contact form opens the visitor's email program (no server); the contact email is the one from the ColdTrust site; the Docker setup is still not built here (the nginx and Dockerfile changes are consistent with each other and tested only by reading), so run `docker compose up --build` once.

## Recall work done in Week 5 (this zip)

New file `src/py_api_rules.py` (syntax-tree rules, hooked into `detect_python` in `src/scanner.py`; `PQC_DISABLE_API_RULES=1` switches it off). It adds python-rsa, PyCryptodome signatures and RSA ciphers, PyNaCl, paramiko, pyOpenSSL, M2Crypto, jose/PyJWT/authlib algorithms (also positional and constant forms), `hashlib.new("md5")`, aliases and `from hashlib import md5`, `hashes.SHA1()`, passlib, werkzeug, uuid3/uuid5, DES/3DES/RC4/Blowfish, key numbers, and command lines given as lists (`subprocess.run(["openssl", "genrsa", ...])`).

| Set | Before | Unseen-rule number (first measured) | After |
|---|---|---|---|
| v1 (old set) | 63.9% | none: rules written from its misses | 91.7% (33 of 36) |
| v2 | 28.2% | none: rules written against it | 100% |
| v3 | 19.2% | **23.1%** (6 of 26) | 80.8% |
| v4 | 33.3% | **55.6%** (10 of 18) | 100% |

**Be honest with the numbers.** The bold ones are the only ones measured on code the rules had not been written for, and each was measured once during development. The "After" column is a development number: each round of rules was written after reading the misses of the earlier sets, and the last after v4. No unseen set is left. If you need a new honest number, write a fifth set first (`data/recall_samples/python_v5`, `# EXPECT:` markers, `python tools/recall_v2.py v5 --write-truth` after adding `v5` to `SETS`), measure once, and do not tune on it. All sets are synthetic and AI-written. Details: `docs/recall_heldout.md`.

Precision of the new rules: run on five real projects (`docs/week5_new_rule_review.md`), 1 of 34 added findings judged not real (a uuid3 call, since lowered to low confidence). That review is an AI's one-pass judgement: read the 34 lines yourself. The Python precision sample (80.0%) was taken before these rules; label a new sample before you quote one combined precision.

Still not found, on purpose: names built at run time, `getattr(hashlib, name)`, `importlib.import_module(...)`, a key loaded without its type being visible (`load_pem_private_key`, certificate `builder.sign`), and some rarely used ciphers.

Tests: all existing tests still pass except the 7 that fail in my sandbox on the untouched original too (they need streamlit, qiskit or sympy). 2407 passed, 100 skipped. `tests/test_py_api_rules.py` has 39 tests (each rule, what must stay quiet, recall locks, the off switch, and the whole scan, migrate, roadmap and report pipeline on the new finding types).

## Still open

- NIST dates (checklist), browser click-through, Docker build, screenshots, rehearsal: see "Not verified here" above.
- Your roadmap said "73 tests" for ML-KEM. Your repo has 32 in `test_mlkem.py` (60 across ML-KEM, demo and hybrid). Quote the number you actually run.
- Java and JavaScript detectors were not touched: the Week 5 rules are Python only.

## Apply it

    cd <folder that contains PQC-main>
    unzip -o PQC-week4-remaining.zip
    cd PQC-main
    git status                              # see what changed; the files in CHANGED_FILES.txt replaced older versions
    pip install -r requirements-docker.txt
    python -m pytest -q
    cd frontend && npm ci && npm test && npm run build && cd ..
    python tools/web_evaluation_charts.py   # regenerate the charts and numbers table
    python tools/recall_v2.py v4            # held-out recall (v2, v3, v4); add --write-doc to refresh docs/recall_heldout.md
    python tools/apply_readme_sections.py   # Web app, ML-KEM and Limitations sections into README.md; also updates its recall row
    docker compose up --build               # then open http://localhost:8080  (demo@example.com / correct horse)

If you edited any file listed in `CHANGED_FILES.txt` since the zip you sent me, compare with `git diff` before overwriting.
