# NIST numbers to verify before they go in the report

The roadmap rule: verify every NIST date and size from the official page. The Roadmap page shows "not verified yet" next to each milestone until you do this. Tick each line, then edit `backend/nist_timeline.py` (`verified: True`, `checked_on: "YYYY-MM-DD"`).

| Item | What to check | Official source |
|---|---|---|
| FIPS 203, 204, 205 | publication date and that they are final | https://csrc.nist.gov/projects/post-quantum-cryptography |
| NIST IR 8547 | its current state (draft or final) and the deprecation and disallow years | https://csrc.nist.gov/pubs/ir/8547/ipd |
| HQC | selection date and any draft standard | https://csrc.nist.gov/projects/post-quantum-cryptography |
| FN-DSA (FIPS 206) | whether it is published | same project page |
| ML-KEM-768 sizes | ek 1184, dk 2400, ct 1088, secret 32 bytes (the tests assert these; confirm once against FIPS 203, Table 3 in the parameter-set section) | FIPS 203 PDF |
| ML-DSA-65 sizes | signature about 3309 bytes, public key about 1952 bytes (used in the Level C suggestion text) | FIPS 204 PDF |

The dates in `backend/nist_timeline.py` were written from memory without access to the NIST site, so treat them as drafts of the facts until you have ticked them.
