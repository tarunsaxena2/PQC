# Roadmap audit: 20 days against the repository

Checked against `PQC_Single_Member_One_Task_Per_Day.pdf`. "Done" means the work exists and a test or a run shows it. "Yours" means it needs a person, a machine or a source I could not reach.

Added after the roadmap: a **Dashboard (home) page** in the structure of the ColdTrust dashboard (sidebar, page banner, KPI cards, one card per project, chart, tables), backed by `GET /dashboard`. The app has 10 pages now; the roadmap listed 9.

Also added after the roadmap: the **Stego Lab** (the second project, `audio_stego/`) with four pages, 11 endpoints and a band on the home dashboard. The app has 14 pages now.

## Week 1: foundation

| Day | Roadmap item | Status | Evidence |
|---|---|---|---|
| 1 | FastAPI skeleton, frozen findings schema, ML-KEM merged, `/docs` opens, ML-KEM tests in CI | Done | `backend/`, `docs/api/openapi.json`, `.github/workflows/test.yml` |
| 2 | SQLAlchemy models, bcrypt, JWT; README with ML-KEM flow and sizes | Done, **sizes not yet checked against NIST** | `backend/models.py`; README "ML-KEM-768" section. The tests assert the FIPS 203 sizes, but nobody compared them with the official PDF |
| 3 | Project and upload endpoints, zip-slip safe, `mlkem_demo()` | Done | live check: zip-slip, zip bomb and non-zip upload all return 400 |
| 4 | Background scan with status polling; HybridKEM | Done | `tests/test_hybrid.py`, `tests/test_api_scans.py` |
| 5 | Findings endpoints, API tests, 20 wrong Python findings with reasons | Done | `docs/python_fp_audit.md` (20 rows) |

## Week 2: UI and detector

| Day | Roadmap item | Status | Evidence |
|---|---|---|---|
| 1 | React login and projects; ignore test dirs, import-only rule | Done | clicked through in a browser |
| 2 | New Scan page; comment and string fixes with regression tests | Done | clicked through; regression tests green |
| 3 | Findings table; new sample, AI labelling disclosed, new precision | Done, **labels need a person** | 80.0% (24 of 30), `docs/python_precision_v2.md`; every label is `Claude (AI)` |
| 4 | Finding detail; ground truth and recall | Done | `data/ground_truth.yaml`, `docs/recall_python.md` |
| 5 | End-to-end; one consistent numbers table; "a new user runs it without help" | Done except the usability test | README, `docs/evaluation_numbers.md` agree. **Yours:** have one person who has never seen the app run the flow |

## Week 3: migrator

| Day | Roadmap item | Status | Evidence |
|---|---|---|---|
| 1 | Dry-run migrate, SHA-1/MD5 to SHA-256 | Done | `tests/test_api_migrate.py`; dry run leaves files untouched |
| 2 | Diff viewer, AES-128 to AES-256, weak modes flagged | Done | Migrate page in the browser (Level A diff, Level C suggestion) |
| 3 | Apply, patched ZIP, HybridKEM templates, no auto-patch for signatures | Done | `tests/test_migrator_hybrid.py` |
| 4 | Re-scan after patch, test runner, rollback | Done | `test_a_patch_that_breaks_the_projects_tests_is_rolled_back` |
| 5 | History page, 10+ migrator tests, `patch_verify` in the pipeline | Done | 37 migrator tests; History page |

## Week 4: evaluation, reports, demo

| Day | Roadmap item | Status | Evidence |
|---|---|---|---|
| 1 | Roadmap page and endpoint; NIST dates verified; charts | Done, **NIST dates not verified** | `docs/charts/`; the Roadmap page shows "not verified yet" until you check `docs/nist_verification_checklist.md` |
| 2 | CBOM and PDF endpoints; ML-KEM demo page marked educational | Done | live: valid CycloneDX 1.6, valid PDF, demo runs |
| 3 | Docker compose, seed account; report chapters with verified numbers | Written, **Docker not built**; report filled | `docker-compose.yml`, `backend/seed.py`; `docs/final_report.md` section 10 now has no placeholder |
| 4 | Web chapter, a screenshot of every page, README placeholders filled, honest limitations | Done | `docs/screenshots/` (14), README has no `[RESULT]`, Limitations section |
| 5 | Fresh-machine run, 5-minute script, viva Q&A, backup recording | Script and Q&A done; **rest is yours** | `docs/demo_script_web.md`, `docs/viva_questions.md`. Yours: second laptop, offline run, backup screen recording, two timed rehearsals |

## What is still open

1. **Docker**: run `docker compose up --build` once on a real machine. Not possible in my sandbox.
2. **NIST**: verify the dates and the ML-KEM and ML-DSA sizes against the official pages, then set `verified` in `backend/nist_timeline.py`.
3. **Labels**: a person reviews the 30 Python precision labels and the 34 added findings in `docs/week5_new_rule_review.md`.
4. **Usability test, backup recording, rehearsals** (Week 2 Day 5, Week 4 Day 5).
5. **Report facts only you know**: `docs/final_report.md` section 11 still has `[CONFIRM: state the real duration ...]` (the plan says four weeks, the repository reflects six). `docs/day1_setup.md` and `docs/risk_model.md` have blanks for dates and a meeting note.
6. **Roadmap rules for you**: one branch per feature, commit messages as `type: description (fixes #N)`, read your own diff before merging, last two days of Week 4 as buffer.

## Not measured, and now said so in the documents

Recall on real repositories (nothing was hand-annotated), the AI second opinion, a public deployment and its cold-start time. The README and the final report now say "not measured" instead of showing a placeholder.
