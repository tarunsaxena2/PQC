"""video_pqc.py - the video project with ML-KEM-768 + AES-256-GCM instead of RSA + CRC32 (Week 3, Day 2).

The hybrid blob (pqc_stego/hybrid.py) is cut into slices with the PINNED slice_bytes() (pipeline.py) and each slice
is written into one frame with the pinned embed_bits_in_frame() (xor_lsb.py): a 16-bit length header, then the slice
bits. The frames are chosen by frame_select_v2 from a 256-bit key. The pinned code is imported, never edited.

    embed(frames, message, ek, frame_key, project_dir=PINNED_VIDEO, max_frames=60) -> {"frames", "selected", "blob_bytes"}
    extract_blob(stego_frames, frame_key, project_dir=PINNED_VIDEO, max_frames=60) -> bytes   (no KEM key needed)
    extract(stego_frames, frame_key, dk, project_dir=PINNED_VIDEO, max_frames=60)  -> message (str)

The receiver needs TWO secrets: the ML-KEM decapsulation key and the 256-bit frame key. The frame key cannot be
derived from the KEM secret, because the KEM ciphertext is stored in the very frames that key selects.
The pinned CRC32 integrity check is replaced by the AES-GCM tag; the associated data is a fixed label.
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

from . import hybrid
from .frame_select_v2 import select_indices

ROOT = Path(__file__).resolve().parent.parent
PINNED_VIDEO = ROOT / "data" / "targets" / "steganography"
MAX_FRAMES = 60
HEADER_BITS = 16                      # the pinned slice header: length of the slice in bytes
AAD = b"pqc-stego/video/v1"


def _pinned(project_dir):
    """Import the pinned pipeline and xor_lsb modules from project_dir (read only)."""
    project_dir = Path(project_dir).resolve()
    if not (project_dir / "xor_lsb.py").exists():
        raise FileNotFoundError(f"xor_lsb.py not found in {project_dir}; clone the pinned video project first")
    if str(project_dir) not in sys.path:
        sys.path.insert(0, str(project_dir))
    mods = {}
    for name in ("pipeline", "xor_lsb"):
        module = importlib.import_module(name)
        if Path(module.__file__).resolve().parent != project_dir:
            raise ImportError(f"a different {name} is already loaded from {module.__file__}")
        mods[name] = module
    return mods["pipeline"], mods["xor_lsb"]


def embed(frames: list, message: str, ek: bytes, frame_key: bytes, project_dir=PINNED_VIDEO,
          max_frames: int = MAX_FRAMES) -> dict:
    """Encrypt message for ek and hide it in frames chosen by frame_key. The input frames are not changed."""
    pipeline, xor_lsb = _pinned(project_dir)
    blob = hybrid.encrypt(ek, message.encode("utf-8"), AAD)
    selected = select_indices(frame_key, len(frames), max_frames)
    slices = pipeline.slice_bytes(blob, len(selected))
    out = list(frames)
    for index, piece in zip(selected, slices):
        need = HEADER_BITS + 8 * len(piece)
        if need > frames[index].size:
            raise ValueError(f"frame {index} holds {frames[index].size} bits but a slice needs {need}; "
                             f"use larger frames or more frames")
        header = [int(b) for b in format(len(piece), "016b")]
        out[index] = xor_lsb.embed_bits_in_frame(frames[index], header + list(xor_lsb.bytes_to_bits(piece)), start=0)
    return {"frames": out, "selected": selected, "blob_bytes": len(blob)}


def extract_blob(stego_frames: list, frame_key: bytes, project_dir=PINNED_VIDEO, max_frames: int = MAX_FRAMES) -> bytes:
    """Collect the raw blob from the frames chosen by frame_key. Raises HybridError if a header is impossible."""
    _, xor_lsb = _pinned(project_dir)
    parts = []
    for index in select_indices(frame_key, len(stego_frames), max_frames):
        frame = stego_frames[index]
        length = int("".join(str(b) for b in xor_lsb.extract_bits_from_frame(frame, HEADER_BITS, start=0)), 2)
        if HEADER_BITS + 8 * length > frame.size:
            raise hybrid.HybridError(f"frame {index}: slice header {length} bytes does not fit (wrong key or damaged video)")
        bits = xor_lsb.extract_bits_from_frame(frame, 8 * length, start=HEADER_BITS)
        parts.append(xor_lsb.bits_to_bytes(bits)[:length])
    return b"".join(parts)


def extract(stego_frames: list, frame_key: bytes, dk: bytes, project_dir=PINNED_VIDEO,
            max_frames: int = MAX_FRAMES) -> str:
    """Collect the blob and decrypt it. Raises hybrid.HybridError for changed frames or a wrong key of either kind."""
    blob = extract_blob(stego_frames, frame_key, project_dir, max_frames)
    return hybrid.decrypt(dk, blob, AAD).decode("utf-8")
