# Attack evidence (draft, Week 2)

Author: Vaibhav Gautam. Started Week 2, Day 3; finished in Week 3, Day 5 (video attacks, versions, what we did not show).
Pinned targets: image `bb6d944c17c964acab98a10dad0071eb26633e79`, video `45148063f99577e3064e3ef45392e2ecbd8c0e45`.
Measured on: Python 3.12.3, Linux; qiskit 2.6.1, qiskit-aer 0.18.0, kyber-py 1.2.0, cryptography 46.0.6, sympy 1.14.0, Pillow 12.1.1, numpy 2.4.4. Repo commit of the scripts: fill in with `git rev-parse --short HEAD` when you commit. Every quantum result is Aer simulator, toy size.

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

## 5. Not shown yet

Video attacks and the PQC video variant (Week 3); noise, hardware runs and other removed items are not done. Numbers above are for toy sizes chosen by the scripts, not the sizes the apps use.
