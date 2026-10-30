# Where post-quantum cryptography goes in each project (draft)

Author: Vaibhav Gautam. Phase 2, Week 1, Day 4. DRAFT: the prototypes (Weeks 2 and 3) test these placements; nothing here is claimed as working yet.
Data: `data/pqc_recommendations.json` (v0.1), shown by `python -m src.pqc_advisor`. Sizes verified in `docs/pqc_sizes_verification.md`.

## The idea in one picture

```
sender                                         receiver
message --AES-256-GCM--> ciphertext+tag         holds ML-KEM-768 secret key (2400 B)
   ^ key from HKDF-SHA256(shared secret)
ML-KEM-768 encapsulate(receiver public key 1184 B) --> KEM ciphertext (1088 B)

hidden in the cover:  [KEM ciphertext 1088 B][nonce 12 B][GCM ciphertext + tag 16 B]
```

Only the blob is hidden. No secret key is ever hidden. The blob adds 1116 bytes to the message.

## Per layer

| Layer | Image project (Final-Year-project-part1) | Video project (Secure-Video-Steganography) |
|---|---|---|
| Encryption | Textbook RSA (256-bit modulus in use; R-channel module n < 256) becomes ML-KEM-768 + HKDF + AES-256-GCM. The blob goes into the pixels with the project's own LSB functions. | Textbook RSA (1024/2048/3072) becomes the same hybrid scheme. The blob is split across the selected frames using the project's own slicing. The one-block message limit disappears. |
| Frame-selection key | None today (keyless embedding). Nothing to migrate. | SHA-256 of a passphrase (frames 0 to 255 only) becomes `frame_select_v2`: 256-bit key, HKDF-SHA256, HMAC-SHA256 over every frame index. |
| Integrity | None today. The GCM tag adds one. | CRC32 becomes the AES-GCM tag with the frame header as associated data. |

## Open points (to settle by testing, not by argument)

1. **Capacity.** 1116 bytes is 8928 bits of overhead. Whether the cover has room depends on its size and on the project's LSB functions; Week 2 Day 4 measures it.
2. **Detectability.** A larger payload may be easier to detect. The roadmap says to measure this and report the result either way.
3. **Where the receiver's key lives.** The prototypes generate keys in tests only; no key file is committed.
4. **Optional, not scored:** ML-DSA-65 signature (public key 1952 B, signature 3309 B) over the blob. Removed from the 4-week scope; listed so the report can say it was not done.

## What this does not claim

The score drop after migration is shown by the same risk engine in Week 3, not here. kyber-py is not hardened; production use needs liboqs-python.
