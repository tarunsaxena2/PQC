# Chapter: the Stego Analyzer (Vaibhav, Week 4)

Code: `stego_analyzer/`. Page: Stego Analyzer in the dashboard. Spec and assumptions: `docs/analyzer_spec.md`. Tests: `tests/test_stego_analyzer.py` (52 tests; the one that runs the real Shor circuit is marked slow).

Measured on: Python 3.14.5 on Windows; qiskit 2.5.2, qiskit-aer 0.17.2, kyber-py 1.2.0, cryptography 47.0.0, Pillow 12.3.0, numpy 2.5.3. The code is the working tree committed as `0fcaeda`. Note: `requirements.txt` pins qiskit 2.6.1 and qiskit-aer 0.18.0, but qiskit 2.5.2 and qiskit-aer 0.17.2 were installed on this machine. Every quantum result is Aer simulator, toy size.

## 1. What it does

The analyzer takes one image made by our image project (LSB) or by the XOR-LSB embedder of our video project, and optionally the RSA public key `e,n`. It answers these questions:

1. Which hiding mechanism is in the image? LSB, XOR-LSB, or nothing recognised.
2. What is hidden? RSA ciphertext blocks, an ML-KEM-768 + AES-256-GCM hybrid blob, plain text, or unrecognised. The hidden data is shown as found, in the report and the page (the first 6000 characters in a scrollable box, and a download). For ciphertext this is the encrypted text, not the message.
6. For small keys: an opt-in classical attack (`--classical`, a checkbox on the page). With the public key and a modulus of at most 64 bits, an ordinary computer factors it in milliseconds and the message is read and checked. The Shor circuit on the simulator handles N up to 35 only; for a larger modulus of up to 64 bits the quantum stage says so and points to this stage, and the CSV says the classical attack was not requested. It is labelled as not quantum, it is a separate stage from the Shor circuit (which never calls it), it refuses toy-size keys and anything above 64 bits, and a failure does not mean the key is safe.
7. For your own images: owner mode. If you hold the RSA private key `d,n` you can read the exact message back (command line `--private-key` or the password box on the page). It is not an attack, it works only for the image project's RSA + LSB layout, and the key is never written into a report. The image project's app keeps its key pair only in the running session and does not show it, so for images made in the app only the app's own Extract tab can read the message.
3. For a toy-size RSA key: can the real Shor circuit break it? The factors come only from the measured counts of the circuit (`stego_analyzer/quantum_stage.py`); no classical factoring is used.
4. For a larger key: a labelled estimate (`stego_analyzer/estimate.py`), never a run and never a time to break a key.
5. How risky is it, and what should be done? The risk % comes from the same engine and weights as the Risk Score page (`src/risk_score.py`), and the recommendation from `src/pqc_advisor.py`.

## 2. How it decides

Detection is by structure, not by statistics. The image is read like the pinned code reads it. For each mechanism the 32-bit length header and the payload are read. A mechanism is accepted only if the header length fits the image and the payload is hexadecimal or printable text. In a clean image the header is random and fits only rarely, and a random payload is not text, so a clean image is not taken for a stego image. The share of 1s in the LSB plane is reported for information and never decides the result.

The cipher is identified from the payload:

- With the public key: the payload must be a whole number of fixed-width blocks, each below n. The modulus size is then exact. A key that fits only by chance is separated from a hybrid blob by the whole-block check, and the evidence line shows how likely a chance fit is.
- Without the key and with a repeated block: the block width is not stored in the image. A width counts only if more blocks repeat than chance would give (textbook RSA is deterministic). The result is a list of candidate modulus sizes; the risk is scored over the list and the worst case is the headline.
- Without the key and without a repeated block (a short message, or one with all-different characters): the image project's app does not show the public key of an RSA + LSB image, so this case matters. A hex payload of at least 16 digits and under 1116 bytes is called *probable* RSA by elimination (this project writes only plain text, RSA hex blocks and the hybrid blob). The report says `confidence: by elimination`, lists every width that divides the payload as candidate sizes, and scores the padding as unknown, so the risk is a little lower than for confirmed textbook RSA.
- A hybrid blob: at least 1116 bytes, near-uniform bytes, no significant repeated block. It is recognised by size and entropy; its KEM ciphertext cannot be checked without the receiver's key.

## 3. The labelled test set and the result

The test set is built by `extras/make_analyzer_testset.py` from the pinned embedders (LSB of the image project, XOR-LSB of the video project) and our PQC hybrid. It has 23 images in five groups. Private keys are not written (the option `--demo-keys` writes throwaway test keys for the RSA test images, for demonstrating owner mode, and is off by default). `extras/run_analyzer_testset.py` runs the analyzer on every image and compares each answer with its label (status, method, cipher kind, damaged flag, exact modulus size, error reason).

Result on this machine: **23 of 23 correct with the public key given**.

| Group | Images | Correct |
|---|---|---|
| clean images | 2 | 2 |
| made by our tools (LSB and XOR-LSB; plain text, toy RSA, 32-, 256- and 511-bit RSA, ML-KEM blob) | 10 | 10 |
| made by another tool or format (every LSB random, JPEG, R-channel method, grayscale, RGBA, tiny image) | 6 | 6 |
| not readable (not an image, truncated, empty) | 3 | 3 |
| damaged (payload bits flipped, length header flipped) | 2 | 2 |

The exact moduli found with the key were 4 and 5 bits (the toy keys), 32, 256 and 511 bits (the 512-bit case produced a 511-bit modulus), and the XOR-LSB RSA image gave 256 bits.

Without the key, the 6 RSA images were still identified as RSA and the true block width was among the candidate sizes in all 6. With the two toy keys, the real Shor stage (Aer simulator, toy size) recovered the message in 2 of 2 cases. No evidence record was written by these runs. The slow analyzer test ran the real circuit for N = 15 in 5 seconds on this machine. One command-line run for N = 21 (`--shor`, the 5-bit key) took 29.8 seconds from start to finish, including Python start-up (one run, not an average).

The whole project suite (2261 passed, 9 skipped, 29 deselected; run on this machine) includes these tests. Two tests of the suite fail on this machine and are not from the analyzer: `test_patch_web.py::test_verify_all_updates_the_badges` (depends on the Node setup) and `test_quantum_env.py::test_installed_versions_match_the_pins_in_requirements` (the qiskit versions above).

## 4. What the tests check beyond the table

Each of these checks was shown to fail when the code is deliberately broken: a payload accepted without checking that it is text; any repeated block counted as RSA; the Shor stage factoring classically (also checked by the project's static guard); the Shor stage attacking the wrong block or decrypting with the wrong exponent; the risk using the wrong exposure; the evidence file being written by default.

Two weaknesses were found while testing and fixed: a small-modulus estimate that was wrong with confidence on short messages, and a modulus close to a power of 256 that was not recognised even with the right key. Each has a test.

## 5. What was not shown, and the limits

- Only the two formats of this project are understood. Images from other tools, other layouts, the R-channel method, JPEG-compressed images and damaged images are reported as not recognised, never guessed. "Nothing recognised" does not prove an image is clean.
- The XOR-LSB test images use the XOR mechanism of the video project's embedder with the image project's wire format (32-bit length and text). The video project's own per-frame format is not analysed.
- Without the public key, an RSA message whose characters are all different (or that is very short) has no repeated block to confirm RSA. Under 1116 bytes it is reported as probable RSA by elimination, not as confirmed; a hex payload that does not come from this project would be taken for probable RSA too. A long such message (1116 bytes or more) is taken for a hybrid blob. With the key it is found exactly.
- A wrong key whose modulus is just below a power of 256 can fit a ciphertext by chance; the evidence line shows how likely that is.
- The test images are synthetic covers made by our own tools, not photographs. The analyzer was not run on images from other steganography tools.
- Real Shor runs only for N up to 35 on the simulator. Larger sizes get a labelled estimate. No result here says that RSA-1024 or RSA-2048 can be broken today.
- The risk % is a heuristic from stated weights and assumptions, not a probability. The assumptions X, Y and Z are provisional.
- The hybrid recognition and the post-quantum payloads rest on kyber-py, an educational library that is not hardened.
- Assumptions still to agree with sir: the public key as an optional input; the two formats covered; the toy limit N <= 35.

## 6. How to reproduce

```
python extras/make_analyzer_testset.py --out outputs/analyzer_testset
python extras/run_analyzer_testset.py --shor
python -m stego_analyzer.pipeline --input outputs/analyzer_testset/lsb_rsa_256bit.png --public-key E,N
python -m pytest -q tests/test_stego_analyzer.py
python -m pytest -m slow -q tests/test_stego_analyzer.py
```
The public key of each test image is in `outputs/analyzer_testset/manifest.json`.
