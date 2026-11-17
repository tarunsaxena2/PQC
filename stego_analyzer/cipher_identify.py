"""cipher_identify.py - what is the hidden payload? (Week 4, Day 2)

Input: the hidden text the container carried (hexadecimal or printable text) and, optionally, the public key (e, n).

    kind "rsa_blocks"    fixed-width hex blocks, each a number below n (the pinned rsa_lsb_stego layout)
    kind "mlkem_hybrid"  the pqc_stego hybrid blob: KEM ciphertext 1088 B | nonce 12 B | AES-GCM body + 16 B tag
    kind "plaintext"     printable text that is not hex: nothing is encrypted
    kind "unrecognised"  anything else; the analyzer says so and does not guess

How the modulus size is found
    with the public key   exact: n.bit_length(), and every block must be below n
    without it            an ESTIMATE. The block width W (hex digits) is not written in the image. It must divide the
                          payload length and leave at least 3 blocks, and a width counts only if MORE blocks repeat than
                          chance would give (Poisson tail below 0.001; textbook RSA is deterministic, so the same character
                          gives the same block). Several widths can fit, so the result is a list of candidate sizes (at most
                          4 x W bits each); the risk is scored over that list. A message whose characters are all different
                          has no repeated block, so nothing can be said: the result is then "unrecognised", not a guess.

    by elimination       With no key and no repeated block, a hex payload SHORTER than a hybrid blob (under 1116 bytes) is called
                          "probable RSA": the formats this project writes are plain text, RSA hex blocks and the hybrid blob, and the
                          first and the last are ruled out. This is a weaker claim than the two above; the label says "probable",
                          the modulus size is a list of every width that divides the payload, and giving the public key confirms it.
                          A hex payload that does not come from this project would be taken for RSA too: that is the cost of the rule.

How an ML-KEM blob is told from RSA text: it is at least 1116 bytes, its bytes are near-uniform (entropy >= 7.5 bits per
byte) and no block repeats significantly at any width of 8 hex digits or more. With the public key, a key that fits is
conclusive when random bytes would fit it with a probability below 10 % (the length must be a whole number of blocks AND
every block must be below n). A modulus very close to a power of 256 is the weak case: random data then fits almost every
block, so only the whole-block check separates a blob from RSA text. This is recognition by size and entropy: the KEM
ciphertext cannot be checked without the receiver's key. An RSA message with no repeated character and more than 1116
bytes of ciphertext would be mistaken for it; that case is a limit, not a feature.

Padding hint (RSA): a repeated block means the same character gave the same block, so no random padding is used.
No repeated block among few blocks proves nothing.
"""
from __future__ import annotations

import math
from collections import Counter

KEM_CT_BYTES, NONCE_BYTES, TAG_BYTES = 1088, 12, 16
MLKEM_MIN_BYTES = KEM_CT_BYTES + NONCE_BYTES + TAG_BYTES          # 1116
ENTROPY_MLKEM = 7.5
MAX_WIDTH = 1024
SIGNIFICANCE = 1e-3
ELIMINATION_MIN_HEX = 16                                            # 8 bytes: shorter hex is not called RSA at all
KEY_FIT_CHANCE_LOG10 = -1.0
MIN_BLOCKS = 3
WIDE = 8                                                            # widths from 8 hex digits (32-bit modulus) up


def entropy_bits_per_byte(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _blocks(hex_text: str, width: int) -> list:
    return [int(hex_text[i:i + width], 16) for i in range(0, len(hex_text), width)]


def _duplicates(blocks: list) -> int:
    return len(blocks) - len(set(blocks))


def duplicate_pvalue(blocks: int, width: int, dups: int) -> float:
    """Chance of seeing at least `dups` repeated blocks among `blocks` uniform random blocks of `width` hex digits
    (Poisson approximation of the birthday count)."""
    if dups <= 0:
        return 1.0
    if width >= 4:
        lam = blocks * (blocks - 1) / 2 * 2.0 ** (-4 * width)
    else:
        m = 16 ** width
        lam = blocks - m * (1 - (1 - 1 / m) ** blocks)
    if lam <= 0.0:
        return 0.0
    term, cdf = math.exp(-lam), 0.0
    for i in range(dups):
        cdf += term
        term *= lam / (i + 1)
    return max(0.0, 1.0 - cdf)


def candidate_widths(length: int) -> list:
    return [w for w in range(2, min(length, MAX_WIDTH) + 1, 2) if length % w == 0 and length // w >= MIN_BLOCKS]


def _padding_hint(dups: int, blocks: int) -> tuple[str, str]:
    """(hint text, f4 level for the risk engine)."""
    if dups > 0:
        return (f"{dups} of {blocks} blocks repeat: the same character always gives the same block, so there is no "
                f"random padding (textbook RSA)", "no_padding_deterministic")
    if blocks >= 8:
        return (f"no block repeats among {blocks} blocks: padding is not determined", "padding_without_aead")
    return (f"only {blocks} blocks: too few to judge padding", "padding_without_aead")


def _result(kind: str, label: str, **extra) -> dict:
    out = {"kind": kind, "label": label, "evidence": [], "modulus_bits": None, "modulus_bits_candidates": [],
           "modulus_source": None, "block_hex_width": None, "blocks": None, "duplicate_blocks": None,
           "padding_hint": None, "f4_level": None, "key_matches": None, "modulus": None, "payload_bytes": None, "confidence": None,
           "message_bytes": None, "is_post_quantum": False}
    out.update(extra)
    return out


def identify(payload, public_key=None, damaged: bool = False) -> dict:
    """Identify the payload. public_key is (e, n) or None."""
    text = payload.decode("ascii", errors="replace") if isinstance(payload, (bytes, bytearray)) else str(payload)
    text = text.strip()
    if damaged:
        return _result("unrecognised", "damaged payload",
                       evidence=["part of the payload is not text this project writes; it cannot be identified"])
    if not text:
        return _result("unrecognised", "empty payload", evidence=["the payload is empty"])
    is_hex = all(c in "0123456789abcdefABCDEF" for c in text)
    if not is_hex:
        if all(32 <= ord(c) < 127 or c in "\t\n\r" for c in text):
            return _result("plaintext", "plain text, not encrypted", payload_bytes=len(text),
                           evidence=[f"printable text of {len(text)} characters that is not hexadecimal"])
        return _result("unrecognised", "text with unprintable characters",
                       evidence=["the payload is neither hexadecimal nor printable text"])
    if len(text) % 2:
        return _result("unrecognised", "hexadecimal text of odd length", payload_bytes=None,
                       evidence=[f"{len(text)} hex digits cannot be whole bytes"])

    raw = bytes.fromhex(text)
    nbytes, entropy = len(raw), entropy_bits_per_byte(raw)
    notes = [f"hexadecimal text, {nbytes} bytes, entropy {entropy:.2f} bits per byte"]

    # widths that look like RSA: more blocks repeat than chance would give
    widths = candidate_widths(len(text))
    dup_at = {w: _duplicates(_blocks(text, w)) for w in widths}
    significant = [w for w in widths if duplicate_pvalue(len(text) // w, w, dup_at[w]) < SIGNIFICANCE]
    dup_wide = [w for w in significant if w >= WIDE]
    dup_small = [w for w in significant if w < WIDE]
    mlkem_like = nbytes >= MLKEM_MIN_BYTES and entropy >= ENTROPY_MLKEM and not dup_wide

    # 1. with the public key: exact
    key_note = None
    if public_key is not None:
        e, n = public_key
        width = ((n.bit_length() + 7) // 8) * 2
        if len(text) % width == 0:
            blocks = _blocks(text, width)
            if all(b < n for b in blocks):
                dups = _duplicates(blocks)
                # chance that random bytes of this length would pass both checks: whole blocks, and every block below n
                fit_log10 = len(blocks) * (math.log10(n) - width * math.log10(16)) - math.log10(width / 2)
                if dups > 0 or not mlkem_like or fit_log10 < KEY_FIT_CHANCE_LOG10:
                    hint, f4 = _padding_hint(dups, len(blocks))
                    return _result("rsa_blocks", "RSA ciphertext blocks, key matches", modulus_bits=n.bit_length(), modulus=n,
                                   modulus_bits_candidates=[n.bit_length()], modulus_source="public key",
                                   block_hex_width=width, blocks=len(blocks), duplicate_blocks=dups,
                                   padding_hint=hint, f4_level=f4, key_matches=True, payload_bytes=nbytes,
                                   confidence="public key match",
                                   evidence=notes + [f"every one of {len(blocks)} blocks of {width} hex digits is below n "
                                         f"(random data would pass both checks with probability about 10^{fit_log10:.1f})"])
                key_note = "the public key fits by chance, but the payload looks like a hybrid blob"
            else:
                key_note = "the public key does not fit: a block is not below n"
        else:
            key_note = f"the public key does not fit: {len(text)} hex digits are not a whole number of {width}-digit blocks"
        notes.append(key_note)

    # 2. ML-KEM hybrid blob
    if mlkem_like:
        return _result("mlkem_hybrid", "ML-KEM-768 + AES-256-GCM hybrid blob (recognised by size and entropy)",
                       payload_bytes=nbytes, message_bytes=nbytes - MLKEM_MIN_BYTES, is_post_quantum=True,
                       confidence="size and entropy",
                       key_matches=False if public_key is not None else None,
                       evidence=notes + [f"{nbytes} bytes = 1088 KEM ciphertext + 12 nonce + {nbytes - MLKEM_MIN_BYTES} "
                                         f"message + 16 tag; no block repeats; the KEM ciphertext cannot be checked without the key"])

    # 3. RSA without a (matching) key: candidate widths
    rsa_widths = sorted(dup_small + dup_wide)
    if rsa_widths:
        best = rsa_widths[0]
        blocks = _blocks(text, best)
        hint, f4 = _padding_hint(dup_at[best], len(blocks))
        return _result("rsa_blocks", "RSA ciphertext blocks (modulus size estimated, not exact)",
                       modulus_bits_candidates=[4 * w for w in rsa_widths], modulus_source="estimate from block width",
                       block_hex_width=best, blocks=len(blocks), duplicate_blocks=dup_at[best], padding_hint=hint,
                       f4_level=f4, key_matches=False if public_key is not None else None, payload_bytes=nbytes,
                       confidence="repeated blocks",
                       evidence=notes + [f"more repeated blocks than chance at widths {rsa_widths} hex digits; candidate moduli of at most "
                                         f"{[4 * w for w in rsa_widths]} bits; give the public key for the exact size"])

    # 4. by elimination: hex, too short for a hybrid blob, no repeated block to confirm RSA
    if nbytes < MLKEM_MIN_BYTES and len(text) >= ELIMINATION_MIN_HEX:
        wide = [w for w in range(WIDE, min(len(text), MAX_WIDTH) + 1, 2) if len(text) % w == 0]
        if wide:
            return _result("rsa_blocks", "RSA ciphertext blocks (probable, by elimination; modulus size not determined)",
                           modulus_bits_candidates=[4 * w for w in wide],
                           modulus_source="estimate: every block width that divides the payload (by elimination)",
                           duplicate_blocks=0, padding_hint="no repeated block, so padding cannot be judged",
                           f4_level="padding_without_aead", key_matches=False if public_key is not None else None,
                           payload_bytes=nbytes, confidence="by elimination",
                           evidence=notes + [f"no block repeats, but the payload is hexadecimal and {nbytes} bytes, shorter than a hybrid "
                                             f"blob ({MLKEM_MIN_BYTES} bytes); this project writes only plain text, RSA blocks and "
                                             f"hybrid blobs, so RSA is probable; candidate widths {wide} hex digits; give the public "
                                             f"key to confirm it"])

    return _result("unrecognised", "hexadecimal data of unknown structure", payload_bytes=nbytes,
                   key_matches=False if public_key is not None else None,
                   evidence=notes + ["no significant block repetition and not the size of a hybrid blob: the structure cannot be determined"])
