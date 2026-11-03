"""detect_method.py - which embedding mechanism hides data in this image (Week 4, Day 1).

Decision by STRUCTURE, not by statistics. For each mechanism the 32-bit header and the payload are read; the
mechanism is recognised only if the header length fits the image AND the payload is text this project writes:
hexadecimal text (RSA ciphertext blocks or a hybrid blob, as the pinned code writes them) or printable text.
In a clean image the header is random: it fits only with a probability near cap / 2^32, and a random payload is
text with a probability that shrinks by a factor of about 16 per byte, so a clean image is not mistaken for a
stego image. The cost of this rule: a stego image made by another tool or with another layout is reported as
"none recognised", never guessed.

Statistics (share of 1s in the LSB plane) are returned for information only and never decide the result.
"""
from __future__ import annotations

import numpy as np

from .extract import MECHANISMS, read_container

MIN_PAYLOAD_BYTES = 4
DAMAGED_MIN_BYTES = 16
HEX_CHARS = frozenset(b"0123456789abcdefABCDEF")
PRINTABLE = frozenset(range(32, 127)) | {9, 10, 13}


def classify_payload(data: bytes) -> dict:
    """How much of a payload looks like hex text and like printable text (fractions 0..1)."""
    if not data:
        return {"hex_fraction": 0.0, "printable_fraction": 0.0}
    n = len(data)
    return {"hex_fraction": sum(b in HEX_CHARS for b in data) / n,
            "printable_fraction": sum(b in PRINTABLE for b in data) / n}


def _judge(container: dict) -> dict:
    """Accept or reject one mechanism's reading. Adds kind and damaged."""
    res = {**container, "accepted": False, "kind": None, "damaged": False}
    if not container["valid"]:
        res["why"] = container["reason"]
        return res
    data = container["payload"]
    if len(data) < MIN_PAYLOAD_BYTES:
        res["why"] = f"payload of {len(data)} bytes is too short to recognise"
        return res
    stats = classify_payload(data)
    res.update(stats)
    if stats["hex_fraction"] == 1.0:
        res.update(accepted=True, kind="hex", why="header fits the image and the payload is hexadecimal text")
    elif stats["printable_fraction"] == 1.0:
        res.update(accepted=True, kind="text", why="header fits the image and the payload is printable text")
    elif len(data) >= DAMAGED_MIN_BYTES and stats["hex_fraction"] >= 0.9:
        res.update(accepted=True, kind="hex", damaged=True,
                   why=f"header fits the image; {100 * (1 - stats['hex_fraction']):.1f} % of the payload is not hexadecimal")
    elif len(data) >= DAMAGED_MIN_BYTES and stats["printable_fraction"] >= 0.9:
        res.update(accepted=True, kind="text", damaged=True,
                   why=f"header fits the image; {100 * (1 - stats['printable_fraction']):.1f} % of the payload is not printable")
    else:
        res["why"] = "header fits the image but the payload is not text this project writes"
    return res


def lsb_plane_stats(flat: np.ndarray, hidden_bytes: int | None = None) -> dict:
    """Share of 1s in the LSB plane, over the header+payload region and over the rest. Information only."""
    ones = (flat & 1).astype(np.float64)
    out = {"ones_fraction_all": float(ones.mean())}
    if hidden_bytes:
        cut = min(flat.size, 32 + 8 * hidden_bytes)
        out["ones_fraction_region"] = float(ones[:cut].mean())
        out["ones_fraction_rest"] = float(ones[cut:].mean()) if cut < flat.size else None
    return out


def detect(flat: np.ndarray) -> dict:
    """Detect the mechanism. Returns:

    method   "lsb", "xor_lsb", "ambiguous" (both fit) or "none" (nothing recognised)
    payload  the hidden bytes (None for none or ambiguous), kind ("hex" or "text"), damaged (bool)
    tried    for each mechanism: accepted, why
    stats    LSB-plane statistics (information only)
    """
    tried = {m: _judge(read_container(flat, m)) for m in MECHANISMS}
    accepted = [m for m in MECHANISMS if tried[m]["accepted"]]
    result = {"method": "none", "payload": None, "kind": None, "damaged": False, "length": None,
              "tried": {m: {"accepted": t["accepted"], "why": t["why"]} for m, t in tried.items()}}
    if len(accepted) == 1:
        t = tried[accepted[0]]
        result.update(method=accepted[0], payload=t["payload"], kind=t["kind"], damaged=t["damaged"], length=t["length"])
    elif len(accepted) > 1:
        result["method"] = "ambiguous"
    result["stats"] = lsb_plane_stats(flat, result["length"])
    return result
