"""image_pqc.py - the image project with ML-KEM-768 + AES-256-GCM instead of RSA (Week 2, Day 4).

The hybrid blob (pqc_stego/hybrid.py) is turned into hex text and hidden with the PINNED project's
own embed_lsb() and read back with its extract_lsb(); the pinned code is imported, never edited.

    embed(cover_path, message, stego_path, ek, project_dir=PINNED_IMAGE)  -> number of bytes hidden
    extract(stego_path, dk, project_dir=PINNED_IMAGE)                      -> message (str)
    extract_blob(stego_path, project_dir=PINNED_IMAGE)                     -> blob (bytes), no key needed
    capacity_bytes(cover_path, project_dir)                                -> longest message that fits

Hex text doubles the size: a message of m bytes hides 2 * (m + 1116) bytes of text. The pinned LSB
function stores one bit per colour value, in pixel order from the first pixel.
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

from . import hybrid

ROOT = Path(__file__).resolve().parent.parent
PINNED_IMAGE = ROOT / "data" / "targets" / "final-year-part1"
HEADER_BITS = 32          # the pinned LSB function stores the text length in 32 bits


def _lsb(project_dir):
    """Import the pinned lsb_stego module from project_dir (read only)."""
    project_dir = str(Path(project_dir).resolve())
    if not (Path(project_dir) / "lsb_stego.py").exists():
        raise FileNotFoundError(f"lsb_stego.py not found in {project_dir}; clone the pinned image project first")
    if project_dir not in sys.path:
        sys.path.insert(0, project_dir)
    module = importlib.import_module("lsb_stego")
    if Path(module.__file__).resolve().parent != Path(project_dir):
        raise ImportError(f"a different lsb_stego is already loaded from {module.__file__}")
    return module


def capacity_bytes(cover_path, project_dir=PINNED_IMAGE) -> int:
    """Longest message (bytes) that fits in this cover with the hybrid scheme."""
    from PIL import Image
    width, height = Image.open(cover_path).size
    text_bytes = (width * height * 3 - HEADER_BITS) // 8
    return max(0, text_bytes // 2 - hybrid.OVERHEAD_BYTES)


def embed(cover_path, message: str, stego_path, ek: bytes, project_dir=PINNED_IMAGE) -> int:
    """Encrypt message for ek and hide it. Returns the number of text bytes hidden in the image."""
    lsb = _lsb(project_dir)
    data = message.encode("utf-8")
    room = capacity_bytes(cover_path, project_dir)
    if len(data) > room:
        raise ValueError(f"message is {len(data)} bytes but this cover holds {room} bytes with the hybrid scheme "
                         f"(overhead {hybrid.OVERHEAD_BYTES} bytes, doubled by hex text)")
    text = hybrid.to_hex(hybrid.encrypt(ek, data))
    lsb.embed_lsb(str(cover_path), text, str(stego_path))
    return len(text)


def extract_blob(stego_path, project_dir=PINNED_IMAGE) -> bytes:
    """Read the hidden blob. No key is needed: the pinned embedding is keyless."""
    lsb = _lsb(project_dir)
    return hybrid.from_hex(lsb.extract_lsb(str(stego_path)))


def extract(stego_path, dk: bytes, project_dir=PINNED_IMAGE) -> str:
    """Read the blob and decrypt it. Raises hybrid.HybridError if it was changed or the key is wrong."""
    return hybrid.decrypt(dk, extract_blob(stego_path, project_dir)).decode("utf-8")
