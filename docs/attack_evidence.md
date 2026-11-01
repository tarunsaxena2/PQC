# Attack evidence (Week 3)

Author: Vaibhav Gautam. Started Week 2, Day 3; finished in Week 3, Day 5 (video attacks, versions, what we did not show).
Pinned targets: image `bb6d944c17c964acab98a10dad0071eb26633e79`, video `45148063f99577e3064e3ef45392e2ecbd8c0e45`.
Measured on: sections 1 to 4 were measured with Python 3.12.3 on Linux (qiskit 2.6.1, qiskit-aer 0.18.0, kyber-py 1.2.0, cryptography 46.0.6, sympy 1.14.0, Pillow 12.1.1, numpy 2.4.4) and have not been re-run on the Windows machine; the commit of their scripts was not recorded. Sections 5 and 6 were measured with Python 3.14.5 on Windows (kyber-py 1.2.0, cryptography 47.0.0) at repo commit 246f0d5. Every quantum result is Aer simulator, toy size.

## 1. R-channel module of the image project (the real key size)

Script: `extras/stego_attack_rchannel.py`. Attacker uses only the stego image and the public key.

| Result | Value |
|---|---|
| Modulus size the module can produce | **8 bits**: `generate_small_keypair()` picks n = p x q with primes below 40 and 128 <= n < 256 |
| Number of different n the generator can produce | 13 (n from 133 to 253), counted by enumerating the generator's rules |
| Survey: 2000 keys drawn with the module's own generator | 2000 broken; all 8-bit; all 13 values of n seen |
| Break 1: factor n, rebuild d, decrypt | works for every key (factoring is instant) |
| Break 2: no factoring, lookup table of n entries built with the public key | works for every key: each character maps to a fixed ciphertext value |
| Demo message | "HELLO QUANTUM" recovered from the red channel |

What this says: the module's security is not a factoring problem at all. With at most 256 possible values the cipher is a fixed substitution, so Shor's algorithm is not needed. The code only supports n < 256; the measured key size is exactly 8 bits, which settles the open size question for this module.

## 2. Toy Shor attack (N = 15 and N = 21)

Script: `extras/stego_attack_toy.py --shor`. The factors come only from the Q1 Shor circuit (`src/q1_shor.py`) on the Aer simulator; `shor_factor_n()` never calls classical factoring (a test makes classical factoring raise an error and checks the attack still works). Each Shor attempt is one evidence record in `data/quantum_runs.json` unless `--no-save` is used.

| N | Factors from Shor | Attempts needed (one run each) | Message recovered |
|---|---|---|---|
| 15 | 3 x 5 | 1 | "HELLO" |
| 21 | 3 x 7 | 1 | "HELLO" |

Shor succeeds in about half of the runs at these sizes, so the number of attempts varies from run to run. The run above is one run, not a rate; the success rate with theory comparison is Tarun's Q1 evidence.

## 3. PQC image variant (ML-KEM-768 + AES-256-GCM)

Code: `pqc_stego/hybrid.py`, `pqc_stego/image_pqc.py` (hides the blob with the pinned `embed_lsb`, reads it with the pinned `extract_lsb`). Attack script: `extras/attack_pqc_image.py`.

| Question | Result |
|---|---|
| Can the attacker extract the hidden data? | **Yes.** The pinned embedding is keyless, so the blob (1129 bytes for a 13-byte message) is read without any key. |
| Is there anything to factor? | **No.** The blob holds a 1088-byte ML-KEM ciphertext, a nonce and an AES-GCM body; the public key is a 1184-byte ML-KEM key. There is no RSA modulus, so Shor's algorithm has nothing to work on. |
| Decrypt with a different ML-KEM key (the attacker's own)? | Fails (authentication error). |
| Tamper test: change one colour value inside the blob | Receiver refuses to decrypt. |
| Receiver with the right key | Reads the message back. |

This does not show that ML-KEM-768 is secure. It shows that the attack route used on the RSA variants (extract, factor, decrypt) has no first step to take here. kyber-py is not hardened; production needs liboqs-python.

## 4. Is the larger PQC payload easier to detect? (measured, not concluded)

Same 13-character message, same 200 x 200 random-noise cover (120000 colour values), one run each: the toy RSA payload changed 403 colour values; the PQC payload changed 9063 (7.55 %). So the PQC payload changes about 22 times more values, because the blob adds 1116 bytes and hex text doubles the size. **No steganalysis test (chi-square, RS) was run**, and a random-noise cover is not a natural image, so this shows the size of the change, not whether it can be detected. The Week 4 analyzer is where detection is tested.

## 5. PQC video variant (ML-KEM-768 + AES-256-GCM, 256-bit frame key)

Code: `pqc_stego/video_pqc.py`, `pqc_stego/frame_select_v2.py`. Attack: `extras/attack_pqc_video.py`. Tests: `tests/test_video_pqc.py`, `tests/test_frame_select_v2.py`, `tests/test_week3_attacks.py`.

Measured on: Python 3.14.5 (Windows), kyber-py 1.2.0, cryptography 47.0.0. Repo commit `246f0d5`. Pinned video project `4514806`: `video_pqc.py` calls the pinned `slice_bytes` and the pinned `embed_bits_in_frame` / `extract_bits_from_frame` unchanged, and refuses to run if a different copy of those modules is loaded.

Setup: 20 trials. Each trial uses a synthetic video of 300 random 90 x 160 frames (not a real video), the message `HELLO QUANTUM`, a fresh 256-bit frame key and a fresh ML-KEM-768 key pair. The attacker has the stego frames and the public key only. The hybrid blob is 1129 bytes and is cut into 60 slices, one per frame.

| Result | Value (20 trials) |
|---|---|
| A key-free scan of the 16-bit length headers over ALL frames finds every data frame | 20 of 20 |
| Frames that look like data but are not (false positives) | 0.15 per video on average |
| The attacker joins the scan hits in frame order and gets the real blob | 17 of 20 |
| An RSA modulus to factor in the blob | none (the key is an ML-KEM key) |
| Decrypt with the attacker's own ML-KEM key | fails, 20 of 20 |
| Change one payload bit in one selected frame | rejected, 20 of 20 |
| The receiver, with both keys, reads the message back | 20 of 20 |
| Highest frame index used | 299 of 300 (the pinned selector never passes 255) |

What this means:
- The data is found and decryption fails. Without the ML-KEM decapsulation key the blob cannot be read, and a changed bit is rejected by the AES-GCM tag.
- The 256-bit frame key does NOT hide which frames carry data. The 16-bit length header is written in plain, and a simple scan finds every data frame. The exposure of the hiding layer therefore stays `keyed_bypassable` after the migration, which is how `src/risk_before_after.py` already scores it. The frame key fixes two classical weaknesses: frames above 255 can now carry data, and the key is 256 random bits instead of a typed password.
- The three failed joins (17 of 20 correct) are consistent with the three false-positive frames in 20 videos (0.15 x 20): one extra frame in the join gives a wrong blob. The attacker could try dropping frames until the join works; that was not attempted.

## 6. Not shown

- No real video. The frames are random bytes, and a lossy codec such as H.264 would destroy the embedded bits; this was not tested.
- No attack on the real RSA key sizes of the video project. The PQC variant has no RSA, and classical factoring of the original sizes was not attempted here.
- No quantum attack on the PQC variants. "Decryption fails" means the attacks we tried failed. It is not a proof of security.
- No steganalysis (chi-square, RS, SPA) on video frames in this repository.
- The header scan is simple (a header of at most twice the longest slice counts as a hit) and the join is naive. A stronger attacker may do better than 17 of 20.
- The 256-bit frame key is not brute-forced; that is out of reach.
- kyber-py is an educational library, not hardened against timing attacks. Production use needs liboqs-python.
- ML-DSA signing is not part of the video prototype.
- The before and after scores come from the risk engine applied to the migrated configuration. They are scored, not measured on the running prototypes.
