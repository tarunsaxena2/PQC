# 5-minute demo script (web app)

Setup (before the audience arrives): `docker compose up`, open http://localhost:8080, log in as `demo@example.com`. Have a ZIP of a small Python project ready (the sample in `demo/sample_repo` works), and the backup recording open in another window. Turn Wi-Fi off once to prove it needs no internet.

| Time | Say | Do |
|---|---|---|
| 0:00 | "Most software still uses RSA and ECC. A quantum computer running Shor's algorithm breaks both, and data recorded today can be decrypted later. This tool finds that cryptography and helps replace it." | Projects page |
| 0:30 | "I upload a project as a ZIP. Nothing is executed; the code is only read." | New Scan: drop the ZIP, watch the progress bar reach done |
| 1:15 | "Each finding has file, line, algorithm, a 0-100 risk, and a flag if it is exposed to harvest-now-decrypt-later." | Findings: sort by risk, filter by severity, open one finding |
| 2:00 | "The detail shows where the key is created and where it is used, and the replacement." | Finding detail: source-sink chain, highlighted line |
| 2:30 | "Migrate first shows a dry run: a diff, and nothing is written. Safe changes are ticked, protocol changes are not, signatures are only suggested." | Migrate: show the diff, tick Level A, Apply with tests on |
| 3:15 | "The patch goes to a copy and the project's own tests run. If they fail it is rolled back. Then it re-scans." | Wait for done, show before and after score, History chart |
| 3:45 | "The roadmap orders the work: fix weak crypto now, then key exchange, then signatures, then hashes." | Roadmap: phases, Mosca bar, change Z to 5 and Recalculate |
| 4:15 | "Reports: a CBOM in CycloneDX format and a PDF for managers." | Reports: download both |
| 4:35 | "And the ML-KEM we generate code for: educational, not production." | ML-KEM demo: Run, point at sizes (1184 / 2400 / 1088) and "secrets match" |
| 4:50 | "Static analysis is not sound, and we report our precision and recall with their limits." | Close on the evaluation chart (`docs/charts/precision_recall.png`) |

If something breaks: say what it is, switch to the backup recording, keep going. Do not debug live.

## Optional: the Stego Lab (60 seconds)

| Time | Say | Do |
|---|---|---|
| 0:00 | "The second project is part of the same dashboard: hide a message in audio with ML-KEM keys." | Stego Lab, Hide in audio: sample clip, a sentence, a passphrase, Hide |
| 0:25 | "The stego file sounds the same, and these are the keys that were used." | Play the stego file; open Sender keys |
| 0:40 | "The receiver decrypts and we measure what hiding did." | Decrypt and measure: message, PSNR, bit errors 0, PASS |
| 0:55 | "If liboqs is missing, the page says so." | Point at the back-end banner |
