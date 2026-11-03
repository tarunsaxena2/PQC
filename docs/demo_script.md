# Demo script (rehearse with Tarun)

Read every number off the screen; none is quoted here. Have the venv active and the pinned targets in `data/targets/`.

1. **Risk and Advisor.** `streamlit run streamlit_app.py`. Show Risk Score, then PQC Advisor (technique, parameter set, sizes, reason per layer).
2. **Before and After.** Show the drop for the image project and for the video project, and read the note that the migrated layers are scored,
   not measured, and that the frame-key layer stays bypassable.
3. **Make the test set.** `python extras/make_analyzer_testset.py --out outputs/analyzer_testset`
4. **Analyzer, toy key with Shor.** Stego Analyzer page: upload `outputs/analyzer_testset/lsb_rsa_toy21.png`, enter the public key from
   `manifest.json` (`e,n`), tick the Shor box. Show: LSB found, RSA blocks, factors from the circuit, the recovered message, the label
   "Aer simulator, toy size".
5. **Analyzer, 256-bit key.** `lsb_rsa_256bit.png` with its key: exact modulus, no Shor run, the labelled qubit estimate, the risk and the Z range.
6. **Analyzer, no key.** Same image, key box empty: candidate sizes, the headline is the worst case.
7. **Post-quantum payload.** `lsb_mlkem.png`: recognised as an ML-KEM hybrid blob, recommendation "keep", low risk, and the remaining weakness
   (keyless embedding; educational library).
8. **Other tools and damage.** `other_rchannel.png`, `other_jpeg_of_stego.jpg`, `clean_noise.png`, `broken_truncated.png`: all "not recognised". Say that
   this does not prove an image is clean.
9. **The whole set.** `python extras/run_analyzer_testset.py --shor` and show the table.
10. **Close with the limits** from `docs/analyzer_spec.md`: our formats only, estimates are labelled, quantum is toy size.
