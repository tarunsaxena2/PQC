# Report chapters (draft): engine, ML-KEM, migrator, evaluation, web and API

Numbers marked (generated) come from `docs/evaluation_numbers.md`; re-run `python tools/web_evaluation_charts.py` and copy them from there. Add the screenshots where marked.

## Engine

The engine (`src/`) is a static analyser. `scanner.scan` finds cryptographic calls with language-specific detectors; `quantum_mapper` maps each to a canonical primitive and a quantum impact (Shor for RSA, ECC and DH; Grover for symmetric ciphers and hashes); `risk` turns that into a 0-100 score from quantum exposure, classical weakness, harvest-now-decrypt-later, exposure and data sensitivity; `recommend` and `cbom` produce the replacement advice and the cryptographic bill of materials. The web scan filters test folders and import-only lines to cut false positives.

## ML-KEM

`src/mlkem/` is a pure-Python ML-KEM (FIPS 203) with the three parameter sets. Correctness is established in layers: the sizes of FIPS 203 Table 3, the NTT against schoolbook multiplication, round trips and implicit rejection, a cross-check with OpenSSL where it has ML-KEM, and the official NIST ACVP key-generation and encapsulation/decapsulation vectors. It is educational: not constant-time and not for production. `HybridKEM` combines X25519 and ML-KEM-768 with SHA3-256 over both shared secrets and both ciphertexts.

## Migrator

Patches have three levels. Level A changes a name or a number in place (SHA-1/MD5 to SHA-256 in security contexts, AES-128 key length to AES-256 where safe) using libcst, and flags weak modes such as ECB without changing them. Level B replaces RSA/ECDH key exchange with a hybrid-KEM template and is a protocol change. Level C (signatures) is a suggestion only. A dry run returns diffs without touching disk; applying works on a copy, runs the project's own tests before and after, rolls back on a regression and re-scans to show the score.

## Evaluation

| Measure | Value |
|---|---|
| Python precision | (generated), 95% interval, AI-labelled |
| Python recall, development set v1 | (generated); the Week 5 rules were written from its misses |
| Python recall, held-out sets v3 and v4, first measured against rules that had not seen them | 23.1% (6 of 26) and 55.6% (10 of 18); see `docs/recall_heldout.md` |
| Precision of the Week 5 rules on five real projects | 1 of 34 added findings judged not real, by an AI's one-pass review (`docs/week5_new_rule_review.md`) |
| Patch round-trip benchmark | (generated) |

Charts: `docs/charts/findings_per_algorithm.png`, `precision_recall.png`, `patch_success.png`. The precision target of 90% in the plan was not met; this is reported as it is. Recall was improved in Week 5 with syntax-tree rules for further library calls (`src/py_api_rules.py`); the report must say which recall numbers are development numbers and which were measured on unseen samples. The samples are small, so the intervals are wide.

## Web application and API

FastAPI serves a JSON API with generated documentation at `/docs`; SQLite stores users, projects, scans, findings and migrations; passwords are bcrypt-hashed and every endpoint except sign-up, login and health needs a JWT. ZIP uploads are size-limited and extracted safely (no zip-slip, symlinks or zip bombs). Scans run as background tasks and are polled. The React interface has these pages: Login/Projects, New Scan, Findings, Finding detail, Migrate, History, Roadmap, Reports and the ML-KEM demo (screenshot of each: ____). `docker compose up` starts the backend and an nginx-served frontend that proxies `/api` to the backend.

## Limitations

See the Limitations section of the README: static analysis is not sound, ML-KEM is educational, signatures are only suggested, precision labels were AI-written, NIST dates are checked against official pages only when marked verified.
