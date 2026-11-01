"""frame_select_v2.py - frame selection with a 256-bit key (Phase 2, Week 3, Day 1).

The pinned frame_selector.py takes SHA-256 of a typed password and uses the positions of the 1-bits as frame
numbers. Two weaknesses, both classical: the positions are only 0..255, so a frame after 255 can never carry
data; and the key is whatever password the user typed.

v2:
    new_key()                          -> 32 random bytes (256 bits)
    select_indices(key, total, count)  -> `count` distinct frame indices in [0, total), sorted, deterministic

HKDF-SHA256 turns the key into a PRF key; HMAC-SHA256 over (total_frames, counter) gives 64-bit draws. A draw is
rejected if it falls in the biased tail, so every index 0..total-1 is equally likely and reachable.
Grover leaves about 2^128 work against a 256-bit key. Selection hides WHICH frames carry data only from someone
who does not scan the frames: the length headers inside the frames stay readable (see extras/attack_pqc_video.py).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32
HKDF_LABEL = b"pqc-stego/v1/frame-select"


def new_key() -> bytes:
    """A fresh 256-bit frame key. The receiver needs it in addition to the ML-KEM decapsulation key."""
    return secrets.token_bytes(KEY_BYTES)


def select_indices(key: bytes, total_frames: int, count: int = 60) -> list[int]:
    """`count` distinct frame indices in [0, total_frames), sorted. Same key and length give the same result."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise ValueError(f"frame key must be {KEY_BYTES} bytes (256 bits)")
    if total_frames < 1:
        raise ValueError("total_frames must be at least 1")
    if count < 1:
        raise ValueError("count must be at least 1")
    count = min(count, total_frames)
    prf_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_LABEL).derive(bytes(key))
    limit = (1 << 64) - ((1 << 64) % total_frames)            # draws at or above this would bias the modulo
    chosen: set[int] = set()
    counter = 0
    while len(chosen) < count:
        block = hmac.new(prf_key, total_frames.to_bytes(8, "big") + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
        for i in range(0, 32, 8):
            draw = int.from_bytes(block[i:i + 8], "big")
            if draw < limit:
                chosen.add(draw % total_frames)
                if len(chosen) == count:
                    break
    return sorted(chosen)
