# Day 1 setup record (Vaibhav)

Date: 29 October 2026. Branch: `vaibhav/week1`.

## Pinned targets

| Project | Commit | Message |
|---|---|---|
| Final-Year-project-part1 (image) | `bb6d944c17c964acab98a10dad0071eb26633e79` | final touches |
| Secure-Video-Steganography (video) | `45148063f99577e3064e3ef45392e2ecbd8c0e45` | Initial commit: RSA + XOR-LSB video steganography |

Both commits were checked out in `data/targets/` (git-ignored; never edited).

## Pipeline run

`python run_pipeline.py --project both`: 431 stage tests OK; `outputs/findings.json` UNCHANGED (6bedece43853); `docs/risk_report.md` UNCHANGED (c443d9936747). Findings: image 21, video 10, total 31 (scanner 0.4.0, schema 1.1).

## Meeting with sir (fill in after the meeting)

| Item | Proposed | Sir's answer |
|---|---|---|
| X: years the secret must stay secret | 5 (also 2, 10) | |
| Y: years to migrate | 2 | |
| Z: years to a large quantum computer | 10, shown as 5, 10, 20 | |
| Exposure | public | |
| Analyzer scope | our own image formats only | |
| Deadline | to be confirmed | |

Met on: ____  Sir's words: ____

After the meeting, copy the answers into `data/manual_facts.json`, block `assumptions`, and set `agreed` to true.
