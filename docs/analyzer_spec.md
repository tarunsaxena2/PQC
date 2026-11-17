# Stego analyzer: what it does and what it does not (Week 4)

Code: `stego_analyzer/`. Page: Stego Analyzer in the dashboard. Command: `python -m stego_analyzer.pipeline --input IMAGE`.

## Scope

The analyzer reads **one image** made by our image project (LSB) or by the XOR-LSB embedder of our video project, finds what is hidden, says what the
payload is, scores the risk with the same engine as the Risk Score page (`src/risk_score.py`, same weights file) and gives the migration
recommendation from `src/pqc_advisor.py`.

The input is the image and, optionally, the RSA public key `e,n`. An attacker who has a stego image normally also has the public key; with it the
modulus size is exact and N can be sent to the Shor circuit. Without it the modulus size is an estimate.

**Assumptions to agree with sir before the report is final** (these are proposals, not decisions):
1. The public key is an allowed input.
2. The analyzer covers the two mechanisms above only, with the image project's wire format (32-bit length, then hex or printable text).
3. Real Shor runs only for N up to the toy limit of the Q2 circuit (35). Larger moduli get a labelled estimate (`estimate.py`), never a run.
4. The risk uses the provisional X, Y, Z of the risk engine; they are shown in every report.

## Stages

| Stage | File | What it does |
|---|---|---|
| read | `extract.py` | opens the image like the pinned code does (RGB, flattened); empty, damaged, non-image and tiny files give a reason |
| detect | `detect_method.py` | reads the 32-bit header and payload with the LSB rule and the XOR-LSB rule; a mechanism is accepted only if the header fits the image and the payload is hexadecimal or printable text |
| identify | `cipher_identify.py` | RSA blocks, ML-KEM hybrid blob, plain text, or unrecognised |
| quantum | `toy_attack.py` -> `quantum_stage.py` | `toy_attack.py` only links the pipeline to the project's one Shor stage (`quantum_stage.attack_toy_rsa`, the real gate-level circuit on the Aer simulator, toy N only). The stage attacks the first block; the adapter decrypts every block with the measured exponent. No classical factoring; no evidence records unless `--save-evidence` is given. Slow: about half a minute for N = 21 (one run on the Windows development machine, including start-up; a slower machine takes longer) |
| estimate | `estimate.py` | for a modulus above the toy limit: labelled logical-qubit estimates and published figures, never a run and never a time to break a key |
| report | `report.py` | techniques, risk %, recommendation, limits; CSV and PDF |

Detection is by structure, not by statistics: in a clean image the 32-bit header is random and fits the image with a probability near capacity / 2^32,
and a random payload is text with a probability that falls by a factor of about 16 per byte. The share of 1s in the LSB plane is reported for
information only and never decides the result.

## What the report shows of the hidden data

The hidden data is shown **as found**, in the report, the CSV, the PDF and the page (with a download of the full text). A plain-text message is shown
as the message. For RSA blocks and for a hybrid blob it is the encrypted text, not the message: the first RSA blocks are listed one per line. The
message is recovered only when the Shor stage breaks a toy key; for a real-size key it cannot be read without the private key, and the page says so.
The page shows the first 6000 characters in a scrollable box; the download holds at most 20000 characters, and the report says when it was cut.

## Owner mode: your own key (optional)

If you made the image yourself and hold the RSA private key `d,n`, the exact message can be read back: `--private-key D,N` on the command line, or the
password box on the page. It is **not an attack**: it only decrypts with the key you give, only for the image project's RSA + LSB layout (one block per
character), and the key is used for this one analysis and never written into a report, the CSV, the PDF or the page state. A hybrid blob needs the
receiver's decapsulation key and is not read. A key on the command line stays in your shell history; the page's box is safer.

**Where the key comes from.** The image project's app keeps its RSA key pair only inside the running session; it is not shown and not saved. So for an
image made in the app, the exact message can be read only by the app's own Extract tab in the same session. For images you make with a script that keeps
the key, and for the test set made with `python extras/make_analyzer_testset.py --demo-keys` (throwaway keys in `demo_private_keys.json`), owner mode works.

Without the private key the analyzer shows the hidden data as found, which for RSA is the encrypted text.

## Classical attack on small keys (optional, separate from the Shor stage)

The project's finding is that its RSA moduli are far too small: below about 64 bits an ordinary computer breaks them in milliseconds. With
`--classical` (or the page's checkbox), the public key `e,n` and RSA blocks, the analyzer factors `n` with Pollard's rho, rebuilds the private
exponent and reads the message (the image project's layout: one block per character). The result is checked: the factors must multiply to `n` and
every decrypted block must encrypt back to the block it came from. It is shown as "classical attack on an ordinary computer (not quantum)".

Rules, so the two attacks never blur:
- It is **not** the quantum stage. `quantum_stage.py` and `toy_attack.py` never call it (a test checks this), and a toy-size key (N up to 35) is refused
  here: it is attacked by the real Shor circuit only, never classically and never as a fallback for Shor.
- It is opt-in, needs the matching public key, and attempts nothing above 64 bits (that is where the quantum estimate applies). A step limit keeps it
  short; "failed" there does not mean the key is safe.
- A 256-bit key from the image project's app is far out of reach of this stage; only the encrypted text is shown for it.
- **Why the Shor box does nothing for a 31-bit key:** the real circuit on the simulator handles N up to 35 only. For a larger modulus of up to 64 bits the
  quantum stage says so and points to this classical attack; the CSV and the page also say that the classical attack was not requested. Above 64 bits
  the report points to the labelled estimate instead.

## How the cipher is identified

- **With the public key:** the length must be a whole number of fixed-width blocks and every block must be below n. The modulus size is exact. A key
  that fits only by chance (a modulus near a power of 256) is told from a blob by the whole-block check; the evidence line shows the probability.
- **Without the key, no repeat (probable):** the image project's app does not show the public key of an RSA + LSB image, and a short or all-different message has
  no repeated block. A hex payload of at least 16 digits and under 1116 bytes is then called *probable* RSA by elimination: this project writes only plain text,
  RSA hex blocks and the hybrid blob. The report says `confidence: by elimination`, lists every width that divides the payload as candidate sizes, and scores
  the padding as unknown (the less severe level, so the risk is a little lower than for confirmed textbook RSA). The public key confirms it.
- **Without the key:** the block width is not in the image. A width counts only if more blocks repeat than chance gives (textbook RSA is
  deterministic). The result is a list of candidate sizes; the risk is scored over the list and the worst case is the headline.
- **ML-KEM blob:** at least 1116 bytes, bytes near-uniform, no significant repeated block. Recognised by size and entropy; the KEM ciphertext
  cannot be checked without the receiver's key.
- **Padding:** repeated blocks mean no random padding (textbook RSA). No repeated block among few blocks proves nothing, and the report says so.
- **A wrong key can fit by chance** when its modulus is just below a power of 256 (most pieces of the ciphertext are then below it). The evidence line
  shows how likely a chance fit is; tested in `tests/test_stego_analyzer.py`.

## Limits (all are stated in every report)

- Only our two formats. Another tool's images, other layouts, other mechanisms (for example the R-channel method), JPEG-compressed images and
  damaged images are reported as not recognised, never guessed.
- "Nothing recognised" does not prove an image is clean.
- Without the key, an RSA message whose characters are all different (or that is very short) has no repeated block to confirm RSA. Under 1116 bytes it is
  reported as **probable** RSA by elimination, with a list of candidate sizes and padding unknown. A long such message (1116 bytes or more) is taken for an
  ML-KEM blob. With the key it is found exactly. A hex payload that does not come from this project would also be taken for probable RSA. This is
  tested in `tests/test_stego_analyzer.py` so a change in behaviour is visible.
- The risk % is a heuristic from stated weights and assumptions, not a probability. The engine has no factor for how the frames are chosen or for
  key entropy.
- Quantum results are Aer simulator, toy size, and slow (the gate-level circuit took about half a minute for N = 21 in one run on the Windows machine). The test images are synthetic covers made by our own tools.
- kyber-py and dilithium-py are educational libraries, not hardened.

## Tests

`tests/test_stego_analyzer.py` (the real-Shor tests are marked slow). The labelled test set is built by `extras/make_analyzer_testset.py` from the
pinned embedders and checked by `extras/run_analyzer_testset.py`, which writes the measured result to `outputs/`.
