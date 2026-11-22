"""owner_mode.py - read YOUR OWN message back with YOUR OWN private key. This is not an attack.

The analyzer is an attacker-side tool: for RSA it can only recover the message when the Shor stage breaks a toy key. When you made the image
yourself you hold the private key (the image project's app keeps it in the session), and then the exact message can be read:

    parse_private_key("d,n")                       -> (d, n)
    decrypt_rsa_blocks(hex_text, (d, n))           -> {"status", "label", "message", "note"}

The layout is the one rsa_lsb_stego writes: the message is encrypted one character at a time, each block is fixed-width hex of
ceil(bits(n) / 8) * 2 digits. The private key is used for the decryption only; it is never stored in the report, the CSV, the PDF or
the page state. Readable text out is the only check there is (a wrong key gives numbers that are not characters).
ML-KEM blobs are not read here: that needs the receiver's decapsulation key, which is not part of this tool.
"""
from __future__ import annotations

import json
import re

LABEL = "decrypted with the private key you gave (owner mode: this is not an attack)"


def parse_private_key(value):
    """(d, n) from 'd,n', 'd n', '{"d":..,"n":..}' or a tuple. None if empty. ValueError for anything else."""
    if value in (None, "", ()):
        return None
    if isinstance(value, (tuple, list)) and len(value) == 2:
        d, n = int(value[0]), int(value[1])
    else:
        text = str(value).strip()
        if text.startswith("{"):
            data = json.loads(text)
            d, n = int(data["d"]), int(data["n"])
        else:
            parts = re.split(r"[,\s;:]+", text)
            if len(parts) != 2:
                raise ValueError("private key must be two numbers: d,n")
            d, n = int(parts[0]), int(parts[1])
    if d < 1 or n < 4:
        raise ValueError("private key values are too small to be an RSA key")
    return d, n


def decrypt_rsa_blocks(hex_text: str, private_key) -> dict:
    """Decrypt per-character RSA hex blocks. status: decrypted, or key_does_not_fit (with a note saying why)."""
    d, n = private_key
    width = ((n.bit_length() + 7) // 8) * 2
    out = {"status": "key_does_not_fit", "label": LABEL, "message": None, "note": ""}
    if not hex_text or len(hex_text) % width:
        out["note"] = f"the payload is not a whole number of {width}-digit blocks for this n: wrong key or not an RSA + LSB payload"
        return out
    blocks = [int(hex_text[i:i + width], 16) for i in range(0, len(hex_text), width)]
    if any(b >= n for b in blocks):
        out["note"] = "a block is not below n: this key does not belong to this image"
        return out
    try:
        message = "".join(chr(pow(c, d, n)) for c in blocks)
    except (ValueError, OverflowError):
        out["note"] = "the numbers are not characters: the private exponent does not match this image"
        return out
    if not all(ch.isprintable() or ch in "\n\t\r" for ch in message):
        out["note"] = "the result is not readable text: the private exponent does not match this image"
        return out
    out.update(status="decrypted", message=message, note=f"{len(blocks)} blocks decrypted")
    return out
