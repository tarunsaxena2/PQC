# Viva questions and answers

**Why is ECDSA (and RSA signing) not auto-patched?**
A signature is not a drop-in replacement. ML-DSA-65 signatures are about 3309 bytes against about 64 for ECDSA, and public keys are about 1952 bytes, so database columns, protocol messages and certificates all change. Signatures are also not exposed to harvest-now-decrypt-later (an old signature cannot be recorded and forged later), so they are lower priority. The tool shows a Level C suggestion and never applies it.

**Why is static analysis not sound?**
Sound would mean it never misses a real case. The scanner reads text and syntax and cannot know values that appear only at run time (an algorithm name read from a config file, code generated on the fly, native extensions). It can also report code that only looks like cryptography. So a clean scan is not a proof, and we report precision and recall instead of claiming correctness.

**What is your precision and recall, and how reliable are they?**
Take them from `docs/evaluation_numbers.md` and `docs/recall_heldout.md`, with their intervals. The samples are small (30 precision labels; 18 to 39 expected usages per recall set), so the intervals are wide. The precision labels were written by an AI and need human review; every recall ground truth is synthetic. Be ready to explain the difference between a development number (the rules were written from those misses: 91.7% on v1) and an unseen-code number (23% then 56% on v3 and v4). We say so in the report.

**Is your ML-KEM safe to use?**
No. It is an educational pure-Python implementation, checked against NIST ACVP vectors for correctness, but it is not constant-time and has had no side-channel review. Real systems should use liboqs, OpenSSL 3.5+ or BouncyCastle.

**Why a hybrid (X25519 + ML-KEM-768) and not ML-KEM alone?**
If a flaw is found in either, the combined key is still safe as long as the other holds. The shared secrets are joined with SHA3-256 together with the ciphertexts. The cost is 32 more bytes on the key and on the ciphertext.

**What stops a patch from breaking the project?**
Patches go to a copy. The project's own tests run before and after; if they pass before and fail after, the patch is rolled back and the reason is reported. The upload is never overwritten. This does not prove the whole application is correct: only that its tests still pass.

**What is harvest now, decrypt later, and Mosca's inequality?**
An attacker records encrypted data today and decrypts it when a quantum computer exists. If the years the data must stay secret (X) plus the years migration takes (Y) exceed the years until such a computer (Z), data is already at risk. X, Y and Z are assumptions you set; the page recalculates.

**Why does the backend run uploaded code's tests, is that safe?**
Uploaded code is only read when scanning. Running tests executes it, in a subprocess with a timeout, so it should be used on code you trust or inside the Docker container. This is a limitation we state.

**Which NIST standards matter here?**
FIPS 203 (ML-KEM, key exchange), FIPS 204 (ML-DSA, signatures), FIPS 205 (SLH-DSA, hash-based signatures); IR 8547 (draft) covers the transition timeline. Quote dates only after checking `docs/nist_verification_checklist.md`.

**Is the audio steganography secure? A PSNR of 97 dB sounds perfect.**
PSNR says the sound is almost unchanged; it does not say the hiding is undetectable. The Stego Lab's own steganalysis test gives p < 0.05 on the sample clips, so a statistical test can tell the stego file from the original. Confidentiality comes from the encryption (ML-KEM keys, AES), not from the hiding.

**Why do the Stego Lab pages say "not the liboqs result"?**
The engine uses liboqs when it is installed. Without it a slower fallback runs. The functions and the measurements of quality and bit errors are the same, but the timings are not the numbers the project reports as headline results, and ML-DSA signatures are unavailable. The page says so instead of hiding it.

**Why does the server keep my cover audio and message for 30 minutes?**
So that the Decrypt and Compare pages can measure quality and bit errors against the original. It is deleted after 30 minutes or with the "delete now" button, each person's files are in their own folder, and the passphrase and the secret key file are not kept.
