# Demo script (rehearse with Tarun)

Read every number off the screen; none is quoted here. Have the venv active and the pinned targets in `data/targets/`.

1. **Risk and Advisor.** `streamlit run streamlit_app.py`. Show Risk Score, then PQC Advisor (technique, parameter set, sizes, reason per layer).
2. **Before and After.** Show the drop for the image project and for the video project, and read the note that the migrated layers are scored,
   not measured, and that the frame-key layer stays bypassable.
3. **Make the test set.** `python extras/make_analyzer_testset.py --out outputs/analyzer_testset`
4. **Analyzer, toy key with Shor.** Stego Analyzer page: upload `outputs/analyzer_testset/lsb_rsa_toy21.png`, enter the public key from
   `manifest.json` (`e,n`), tick the Shor box and wait: the gate-level circuit took about half a minute for N = 21 on the development machine (start it early, or use N = 15, which is faster).
   Show: LSB found, RSA blocks, factors from the circuit, the recovered message, the label "Aer simulator, toy size".
5. **Analyzer, 256-bit key.** `lsb_rsa_256bit.png` with its key: exact modulus, no Shor run, the labelled estimate (logical qubits and published figures, with the line that no time to break a key is given), the risk and the Z range.
6. **Analyzer, no key.** Same image, key box empty: candidate sizes, the headline is the worst case.
6b. **An image made by the image project's own app.** In the app choose RSA (secure) + LSB and hide a SHORT message (for example `Hi`). The app does not show the public key, so upload
   the image here with the key box empty: it is reported as probable RSA by elimination, with candidate sizes and a risk range. Hide `Hello` instead and the repeated
   letter confirms RSA from the blocks alone.
6c. **Owner mode.** `python extras/make_analyzer_testset.py --demo-keys`, then upload `lsb_rsa_256bit.png`, type its `d,n` from `demo_private_keys.json` into the private-key box: the page
   returns the exact message. Say that this is not an attack, that the app's own keys are not shown anywhere, and that without the key only the encrypted text is available.
6d. **A small key falls to an ordinary computer.** `lsb_rsa_32bit.png` with its public key from `manifest.json`: the page shows only the encrypted text and says the modulus is only 32 bits. Tick the
   classical attack box: the message appears, with the factors and the time. Say that this stage is not quantum, that it refuses toy keys (those go to Shor only) and anything above 64 bits.
7. **Post-quantum payload.** `lsb_mlkem.png`: recognised as an ML-KEM hybrid blob, recommendation "keep", low risk, and the remaining weakness
   (keyless embedding; educational library).
8. **Other tools and damage.** `other_rchannel.png`, `other_jpeg_of_stego.jpg`, `clean_noise.png`, `broken_truncated.png`: all "not recognised". Say that
   this does not prove an image is clean.
9. **The whole set.** `python extras/run_analyzer_testset.py --shor` and show the table (the two toy keys make this take about a minute: run it before the demo and show the saved table in `outputs/analyzer_testset_results.md`).
10. **Close with the limits** from `docs/analyzer_spec.md`: our formats only, estimates are labelled, quantum is toy size.
