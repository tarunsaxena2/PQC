# Python false-positive audit (Week 1, Day 5)

> **History:** the 40.0% below is the FIRST sample, measured before the Week 2 fixes. The second sample (80.0%, 24 of 30) is in `docs/python_precision_v2.md`; quote that one.

This is the fix list for Week 2. It takes the Python precision sample (`data/labels/precision_python.csv`, 30 findings, 12 judged real = 40.0%, 95% interval 25-58%, see `docs/metrics.md`) and explains **why** each wrong finding is wrong. The 20 rows are in `data/labels/audit_python_fp.csv`.

**Read this first.** Every label in the sample was written by an AI (the `labeler` column says `Claude (AI)` on all 30 rows), and the reasons below were checked by the same AI against the code shown in the sheet. A person has not yet confirmed them. The `reviewed_by_human` column in the CSV is empty on purpose: read each row and fill it in. Any precision number built on these labels must say that it is AI-assisted.

## What the 20 rows are

The sheet has **18** findings labelled `no`, not 20. All 18 are here. Two more were added so the list reaches 20: `py-009` and `py-013`, which the sheet labels `yes` but where the hash function is only referenced, never called on that line. They are marked `review`, are not counted as wrong, and the 40.0% is unchanged.

## Why they are wrong

| Category | Rows | Roadmap name | Suggested fix for Week 2 |
|---|---:|---|---|
| Import line only | 4 | sirf import | Day 1: report an import only when the imported name is also used (RSA-IMPORT-*, ECC-EDDSA, ECC-IMPORT) |
| isinstance() type check | 2 | new category | Ignore a match that is only an argument of isinstance() (ECC-EDDSA) |
| pow(a, b, m) read as RSA | 4 | galat rule | RSA-MODEXP needs a crypto signal; it is DH, EC maths or number theory here |
| libsodium call read as RSA | 3 | galat rule | RSA-WRAPPER-CALL: name the primitive from the function (crypto_kx_*, crypto_sign_*) |
| modular-inverse helper read as RSA | 2 | galat rule | RSA-MANUAL-INVFUNC: skip a def line; not RSA when used for EC points |
| a number or method that only looks like crypto | 3 | new category | RSA-PUBLIC-EXP: 65537 alone is not enough; RSA-MODEXP: a method called pow is not modular exponentiation |
| hash constructor referenced, not called | 2 | new category | Decide whether a reference to hashlib.sha256 counts (the sheet says yes) |
| **Total** | **20** | | |

The roadmap guessed four reasons: test file, import only, string or comment, wrong rule. In this sample **test file: 0, string or comment: 0, wrong language: 0**. Import only is 4 and wrong rule is 9. Three reasons the roadmap did not list appear: type check (2), a lookalike number or method (3), and a reference with no call (2). So the Week 2 Day 1 item "ignore tests/, fixtures/, mocks/" is not supported by this sample (it may matter on other repos), and import-only plus the wrong-rule group come first.

**Not all wrong findings should be deleted.** 12 of the 20 are `drop` (nothing to report), 6 are `relabel`, and 2 are `review`. The `relabel` rows are real, quantum-vulnerable code with the wrong primitive name: Diffie-Hellman (`py-002`), X25519 and Ed25519 from libsodium (`py-008`, `py-016`, `py-024`) and elliptic-curve arithmetic (`py-007`, `py-015`). The scanner calls all six RSA. Fixing the rule's output is better than hiding them, because they are real findings that now carry the wrong risk and the wrong advice.

## Which rules cause it

Counted over the whole 30-row sample (`yes` / `no`):

| Rule | judged real | judged wrong |
|---|---:|---:|
| RSA-MODEXP | 1 | 5 |
| ECC-EDDSA | 0 | 4 |
| RSA-WRAPPER-CALL | 0 | 3 |
| RSA-MANUAL-INVFUNC | 0 | 2 |
| RSA-PUBLIC-EXP | 0 | 2 |
| RSA-IMPORT-CRYPTOGRAPHY | 0 | 1 |
| RSA-IMPORT-PYTHON-RSA | 0 | 1 |
| ECC-CURVE-NAME | 1 | 0 |
| ECC-ECDH | 1 | 0 |
| HASH-SHA2-HASHLIB | 4 | 0 |
| HASH-SHA2-PYCRYPTODOME | 2 | 0 |
| RSA-GEN-CRYPTOGRAPHY | 2 | 0 |
| RSA-GEN-PYTHON-RSA | 1 | 0 |

Seven rules produce all 18 wrong findings. `RSA-MODEXP` alone has 5 (the only correct one is RSA CRT decryption in python-rsa). Six of the seven were wrong every time they appeared in this sample, but with 1 to 4 rows each that is a sign, not a measurement.

## The 20 rows

| # | Where | Rule | Category | Fix | Why |
|---|---|---|---|---|---|
| A01 | certbot `acme/src/acme/crypto_util.py:16` | RSA-IMPORT-CRYPTOGRAPHY | import-only | drop | Import line only. No RSA, DSA or EC object is created or used on this line. |
| A02 | pyjwt `jwt/algorithms.py:54` | ECC-EDDSA | import-only | drop | A name inside a multi-line `from ... import (...)` block: import only. |
| A03 | python-rsa `rsa/util.py:20` | RSA-IMPORT-PYTHON-RSA | import-only | drop | `import rsa.key`: import only, no key is created or used. |
| A04 | paramiko `paramiko/pkey.py:40` | ECC-EDDSA | import-only | drop | Import of Ed25519PrivateKey only. |
| A05 | pyjwt `jwt/algorithms.py:1015` | ECC-EDDSA | type-check | drop | isinstance() check on Ed25519/Ed448 private keys, used to decide whether to call public_key(). The verify call is on a later line. |
| A06 | paramiko `paramiko/pkey.py:214` | ECC-EDDSA | type-check | drop | isinstance() check to choose which key class to build. No key is created or used on this line. |
| A07 | paramiko `paramiko/kex_group14.py:103` | RSA-MODEXP | wrong-primitive-pow | relabel | pow(f, x, P) is the Diffie-Hellman shared secret of the group14 key exchange. Quantum-vulnerable, but finite-field DH, not RSA. |
| A08 | python-ecdsa `src/ecdsa/ecdsa.py:114` | RSA-MODEXP | wrong-primitive-pow | relabel | pow(x, 3, p) is the elliptic-curve equation inside an ECC library, not RSA. |
| A09 | pycryptodome `lib/Crypto/Math/_IntegerBase.py:263` | RSA-MODEXP | wrong-primitive-pow | drop | pow(n, (p+1)//4, p) and pow(root, 2, p) compute a modular square root: generic number theory, no key involved. |
| A10 | pycryptodome `lib/Crypto/Math/_IntegerBase.py:332` | RSA-MODEXP | wrong-primitive-pow | drop | pow(base, m, self) is a Miller-Rabin primality step: generic number theory, no key involved. |
| A11 | pynacl `src/nacl/bindings/crypto_kx.py:49` | RSA-WRAPPER-CALL | wrong-primitive-wrapper | relabel | lib.crypto_kx_keypair is libsodium's X25519 key-exchange keypair, not RSA. |
| A12 | pynacl `src/nacl/signing.py:189` | RSA-WRAPPER-CALL | wrong-primitive-wrapper | relabel | crypto_sign_seed_keypair is libsodium's Ed25519 signing keypair, not RSA. |
| A13 | pynacl `src/nacl/bindings/crypto_kx.py:76` | RSA-WRAPPER-CALL | wrong-primitive-wrapper | relabel | crypto_kx_seed_keypair is libsodium's X25519 key-exchange keypair made from a seed, not RSA. |
| A14 | python-ecdsa `src/ecdsa/ellipticcurve.py:701` | RSA-MANUAL-INVFUNC | wrong-primitive-modinv | relabel | inverse_mod(z, p) converts an elliptic-curve point between coordinate systems, not RSA. |
| A15 | python-ecdsa `src/ecdsa/numbertheory.py:242` | RSA-MANUAL-INVFUNC | wrong-primitive-modinv | drop | This line is the definition of a modular-inverse helper (def inverse_mod): no key is used. |
| A16 | cpython `Lib/wsgiref/simple_server.py:113` | RSA-PUBLIC-EXP | non-crypto-lookalike | drop | 65537 is the readline size limit (64 KiB + 1) for an HTTP request line. It is also the usual RSA public exponent, which is what the rule looks for. |
| A17 | cpython `Lib/http/server.py:442` | RSA-PUBLIC-EXP | non-crypto-lookalike | drop | Same as py-011: 65537 is the readline size limit of an HTTP request line. |
| A18 | cpython `Doc/includes/mp_newtype.py:82` | RSA-MODEXP | non-crypto-lookalike | drop | op.pow(2, 94) is a method named pow on a multiprocessing demo object in the documentation examples. It is not modular exponentiation. |
| A19 | python-rsa `rsa/pkcs1.py:59` | HASH-SHA2-HASHLIB | reference-no-call | review | A dictionary of hash constructors (name -> hashlib.sha256 ...). The function is referenced, not called, so nothing is hashed here. The sheet labels it yes. |
| A20 | pyjwt `jwt/algorithms.py:321` | HASH-SHA2-HASHLIB | reference-no-call | review | Class attribute SHA384 = hashlib.sha384, a reference used for HS384 signing. Not called on this line. The sheet labels it yes. |

## Checked against today's scanner

Each flagged line was scanned again with the current detectors, using the 11-line excerpt from the sheet (not the whole file). All 20 rows still fire with the same rule, so none of this was fixed by earlier work. Where the real file has more context the result could differ.

## Other things noticed (not counted in the 20)

- `py-003`, `py-018` and `py-028` are labelled `yes` and are real calls, but not security uses: a build-cache digest, a check that an algorithm is supported, and a file integrity checksum. This matters for Week 3 Day 1: SHA-1/MD5 should be auto-patched only in a security context, and these three show what the non-security cases look like.
- `py-012` no longer fires in the excerpt replay. It is a `yes` row, so it does not change the audit, but it is worth a look in Week 2.

## Limits of this audit

- AI labels and AI reasons, no human check yet (above).
- 30 rows from 8 repositories, 3 to 4 rows each. All 8 are cryptography libraries or the Python standard library, so most wrong findings come from library internals (number theory, elliptic-curve maths, wrappers). Application code will have a different mix.
- 30 judged rows give a wide interval (25-58%). Do not quote the 40.0% without it.
- The replay used excerpts, not full files.
