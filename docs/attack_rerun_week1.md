# Attack scripts re-run on the pinned clones

Author: Vaibhav Gautam. Phase 2, Week 1, Day 2. Date: 29 October 2026.
Pinned commits: image `bb6d944c17c964acab98a10dad0071eb26633e79` (final touches), video `45148063f99577e3064e3ef45392e2ecbd8c0e45` (Initial commit: RSA + XOR-LSB video steganography). Python 3.12, Linux, sympy 1.14.0. Every key below is a **toy size chosen by the script**, not the size the projects use in their apps.

## Image project: `extras/stego_attack_image.py --bits N`

`--bits` is new in this work. It sets the modulus size; the script passes N // 2 to the project's `generate_keypair(bits=...)`, which makes two primes of that size. Allowed range 16 to 96. The old script called `generate_keypair()` with the project default (256-bit primes, a 512-bit modulus), which classical factoring cannot finish.

| --bits | actual modulus | factors found | classical factoring time | result |
|---|---|---|---|---|
| 16 | 16 | 137 x 251 | under 0.001 s | BREAK SUCCESSFUL |
| 32 | 32 | 50287 x 52691 | 0.001 s | BREAK SUCCESSFUL |
| 48 | 48 | 12953513 x 14782109 | 0.009 s | BREAK SUCCESSFUL |
| 64 | 64 | 3460587943 x 3572252623 | 0.17 s | BREAK SUCCESSFUL |
| 80 | 80 | 911619727813 x 1055263202407 | 0.25 s | BREAK SUCCESSFUL |
| 96 | 96 | 184053507955579 x 267507108115103 | 3.1 s | BREAK SUCCESSFUL |

Message "HELLO QUANTUM" (13 characters, 13 ciphertext blocks). Times are one run each on one machine; they show the trend, not a benchmark.

## Toy attack: `extras/stego_attack_toy.py --n 15` and `--n 21`

Both: BREAK SUCCESSFUL with message "HELLO" (N = 15 gives 3 x 5, N = 21 gives 3 x 7). Factoring here is still classical (`factor_n`); Shor replaces it in Week 2.

## Video project: `extras/video_attack.py --bits B`

| --bits | actual modulus | frames found without the key | result |
|---|---|---|---|
| 64 | not printed (script stopped first) | none (script stopped) | Not run to the end: the project raises "Message is 5 bytes but this RSA key's single block can only hold 1 bytes". |
| 96 | 95 | 12 | DECRYPTED: HELLO (factoring 0.27 s) |
| 128 | 127 | 16 | DECRYPTED: HELLO (factoring 2.13 s) |

Finding worth keeping for the report: the pinned video code encrypts the whole message in **one RSA block**, so a small key cannot even hold a 5-byte message. This is a limit of the pinned code, not of the attack script.

## What this does not show

- No result here is for the sizes used in the apps (256-bit image modulus, 1024/2048/3072-bit video modulus). Those are not breakable by this classical method in reasonable time; the argument for them is Shor's algorithm, which is only shown at toy size.
- The pipeline (`python run_pipeline.py --project both`) passed on the same clones: 431 tests OK, `outputs/findings.json` and `docs/risk_report.md` UNCHANGED.
