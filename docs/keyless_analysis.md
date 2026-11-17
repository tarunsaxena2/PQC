# Key-free reading of hidden RSA text (`stego_analyzer/keyless.py`)

Goal: show the hidden message from the stego image alone, without the public key (e, n).

## Why it is possible here
The image project encrypts every character on its own with textbook RSA, so the same character always gives the same block, and the
moduli are tiny (8 or 16 bits). That leaves few possible public keys. The search tries them all and keeps the ones whose decryption
is readable text:

| Block width | Modulus | What is tried |
|---|---|---|
| 2 hex characters | n below 256 | every odd semiprime n above the largest block, every private exponent d. Layout A (one character per block, n above 127) and layout B (two base-n digits per character, n below 128) |
| 4 hex characters | n below 65536 | every odd semiprime n above the largest block, with e from the common list (3, 5, 7, ... 65537) and then every odd e up to 257, inside a time budget (default 30 s). Vectorised with numpy, about 0.2 s per exponent |
| 6 or more | above 16 bits | refused |

Candidates are ranked by how much they look like English (letter frequencies plus a small list of common whole words).
`recovered` is only returned when the best text is clearly ahead of the next one AND is either at least 10 characters or mostly common
words. Otherwise the status is `ambiguous` and the best guesses are listed.

## What it is not
- It is not quantum. The result says "classical key search on tiny moduli (NOT a quantum result)".
- With a toy modulus (up to the simulator limit, 35) an optional Shor run can confirm the key: `recover(..., shor=attack_toy_rsa, toy_limit=MAX_TOY_N)`.
  The confirmation compares Shor's private exponent with the one found by the search.
- It cannot read ML-KEM + AES-GCM, AES, or real-size RSA. Nobody can without the key.
- It cannot read a message that is not English-like (the ranking needs that), and two- or three-character messages are guesses.

## Measured (this machine, 14 moduli from 15 to 64507, 13 messages)
Readable messages of 4 or more characters came back exactly in all 14 moduli. "OK" (2 characters) is always `ambiguous`. A random
string like `xK9#qz` is never called `recovered` when wrong. The 16-bit search took 0.2 s when the largest block was above 64000 and at
most about 25 s in the worst case, where every 16-bit modulus is a candidate.

## Use
    python -m stego_analyzer.keyless 0b12...        # a hex payload
    from stego_analyzer import keyless
    keyless.recover_hex(payload_hex, shor=quantum_stage.attack_toy_rsa, toy_limit=quantum_stage.MAX_TOY_N)

## Wiring (done)
`stego_analyzer/pipeline.py` calls `keyless.recover_hex()` when the hidden data is RSA blocks and no usable public key was given
(none, or one that does not fit). The result is `report["keyless"]` (status, message, up to 5 candidate keys and texts, label, notes and,
with `--shor`, the Shor confirmation). It appears in the CSV, the PDF and on the Stego Analyzer page. Turn it off with `keyless=False`
or `--no-keyless`. Tests: `tests/test_keyless.py`, `tests/test_analyzer_wiring.py`.

There is one Shor route: `toy_attack.break_with_shor()` and the key-free confirmation both call `quantum_stage.attack_toy_rsa()` (gate-level
Q2). The old Q1 route in `toy_attack.py` is gone. N = 15 takes about 20 seconds and N = 21 about a minute per base on the simulator.
