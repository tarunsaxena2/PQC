"""extract.py - read an image and the hidden container (Week 4, Day 1).

Two embedding mechanisms are understood, both with the wire format of the pinned image project (lsb_stego.py):
    [ 32-bit big-endian length in bytes ][ payload bytes ]   written into the colour values in row-major order
    "lsb"      bit = value & 1                              (pinned image project, lsb_stego.embed_lsb)
    "xor_lsb"  bit = ((value >> 1) & 1) ^ (value & 1)       (pinned video project, xor_lsb.embed_bits_in_frame)
The image is read like the pinned code reads it: converted to RGB, then flattened (H x W x 3 -> one array).
"""
from __future__ import annotations

import io
import os

import numpy as np
from PIL import Image, UnidentifiedImageError

HEADER_BITS = 32
MECHANISMS = ("lsb", "xor_lsb")


class AnalyzerInputError(ValueError):
    """The input cannot be analysed. .reason is one of: empty, not_an_image, unreadable, too_small."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


MAX_FILE_BYTES = 64 * 1024 * 1024


def _read_bytes(source) -> bytes:
    """The raw bytes of a path, bytes object or uploaded file. Raises AnalyzerInputError if it cannot be read."""
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
    elif hasattr(source, "read"):
        if hasattr(source, "seek"):
            source.seek(0)
        data = source.read()
    else:
        path = os.fspath(source)
        if not os.path.isfile(path):
            raise AnalyzerInputError("unreadable", f"file not found: {path}")
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise AnalyzerInputError("unreadable", f"the file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        with open(path, "rb") as fh:
            data = fh.read()
    if len(data) > MAX_FILE_BYTES:
        raise AnalyzerInputError("unreadable", f"the file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    return data


def load_rgb(source):
    """Read an image (path, bytes or file-like). Returns (flat uint8 array, info dict).

    info: format (e.g. PNG, JPEG), mode (before conversion), width, height, lossy (True for JPEG and similar).
    Raises AnalyzerInputError for an empty file, a file that is not an image, a damaged image or a tiny one.
    """
    data = _read_bytes(source)
    if not data:
        raise AnalyzerInputError("empty", "the file is empty")
    try:
        with Image.open(io.BytesIO(data)) as img:
            info = {"format": img.format, "mode": img.mode, "width": img.width, "height": img.height}
            img.load()
            rgb = np.array(img.convert("RGB"))
    except UnidentifiedImageError as err:
        raise AnalyzerInputError("not_an_image", "the file is not an image this tool can read") from err
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError) as err:
        raise AnalyzerInputError("unreadable", f"the image is damaged or cut short ({type(err).__name__})") from err
    info["lossy"] = (info["format"] or "").upper() in {"JPEG", "MPO", "WEBP"}
    flat = rgb.reshape(-1)
    if flat.size < HEADER_BITS + 8:
        raise AnalyzerInputError("too_small", f"the image holds only {flat.size} colour values")
    return flat, info


def bits(flat: np.ndarray, mechanism: str, start: int, count: int) -> np.ndarray:
    """`count` message bits read from flat[start:start+count] with the chosen mechanism."""
    seg = flat[start:start + count]
    if mechanism == "lsb":
        return (seg & 1).astype(np.uint8)
    if mechanism == "xor_lsb":
        return (((seg >> 1) & 1) ^ (seg & 1)).astype(np.uint8)
    raise ValueError(f"unknown mechanism {mechanism!r}; use one of {MECHANISMS}")


def read_container(flat: np.ndarray, mechanism: str) -> dict:
    """Read the 32-bit header and the payload with one mechanism.

    Returns {"mechanism", "valid", "length", "capacity_bytes", "payload", "reason"}; valid is False when the declared
    length is zero or does not fit in the image (payload is then None).
    """
    capacity = (flat.size - HEADER_BITS) // 8
    head = bits(flat, mechanism, 0, HEADER_BITS)
    length = int("".join(map(str, head.tolist())), 2)
    out = {"mechanism": mechanism, "valid": False, "length": length, "capacity_bytes": capacity,
           "payload": None, "reason": None}
    if length == 0:
        out["reason"] = "header says 0 bytes"
    elif length > capacity:
        out["reason"] = f"header says {length} bytes but the image holds at most {capacity}"
    else:
        payload_bits = bits(flat, mechanism, HEADER_BITS, 8 * length)
        out["payload"] = np.packbits(payload_bits).tobytes()
        out["valid"] = True
    return out
