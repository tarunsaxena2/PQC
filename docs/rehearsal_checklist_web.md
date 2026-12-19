# Demo rehearsal checklist (web app, fresh machine)

Date: ____   Machine: ____   Internet: off

- [ ] `git clone`, then `docker compose up --build` works on a machine that never ran the project
- [ ] http://localhost:8080 opens, demo login works, the sample scan is listed
- [ ] Upload a new ZIP: progress reaches done
- [ ] Findings: sort, filter, open a detail page
- [ ] Migrate: dry run shows a diff and the upload is unchanged; apply Level A with tests; score drops; History shows two points
- [ ] Break a patch on purpose (a test that checks a SHA-1 length): it rolls back with a reason
- [ ] Roadmap: phases, change Z, Recalculate; NIST milestones all show verified (after you checked them)
- [ ] Reports: both files download; CBOM opens as JSON; the PDF opens
- [ ] ML-KEM demo runs for all three parameter sets; "educational, not production" is visible
- [ ] Backup screen recording plays from a second device
- [ ] Timed run 1 (normal): ____ min.  Timed run 2 (switch to recording after a forced failure): ____ s
- [ ] Questions in `docs/viva_questions.md` answered aloud once
