"""layers.py - map each scanner finding to a protection layer (Phase 2, Week 1, Day 2).

The risk score is reported per project and per layer:

    encryption  the cipher that hides the payload (RSA key generation, encrypt, decrypt)
    frame_key   the secret that chooses which frames or pixels carry the payload
    integrity   what protects the payload against change (hashes, signatures; CRC is added in Week 3)

Functions
---------
    layer_of(finding)               -> one of LAYERS, or UNASSIGNED
    by_layer(findings, project)     -> {layer: [findings]}  (every layer is a key, UNASSIGNED included)
    layer_counts(findings, project) -> {layer: number of findings}

Rules (first match wins; see docs/risk_model.md, section 4):
    L1  file name contains "frame_select"                 -> frame_key   (any primitive)
    L2  purpose is sign / verify, or primitive is a hash  -> integrity
    L3  primitive is a cipher or key-exchange primitive   -> encryption
    anything else                                         -> UNASSIGNED  (shown, never dropped)

The mapping never changes a finding and never drops one: the counts of all layers always add up to the
number of findings that went in.
"""
from __future__ import annotations

LAYERS = ("encryption", "frame_key", "integrity")
UNASSIGNED = "unassigned"

FRAME_KEY_FILE_PARTS = ("frame_select",)          # matches frame_selector.py and frame_select_v2.py
INTEGRITY_PURPOSES = {"sign", "verify"}
HASH_PRIMITIVES = {"SHA", "MD5", "HASH", "BLAKE2", "BLAKE3", "HMAC"}
ENCRYPTION_PRIMITIVES = {"RSA", "ECC", "DH", "DSA", "AES", "DES", "3DES", "CHACHA20", "ML-KEM", "KYBER"}


def layer_of(finding: dict) -> str:
    """Return the layer of one finding (the finding is not changed)."""
    file_name = str(finding.get("file", "")).lower().replace("\\", "/")
    primitive = str(finding.get("primitive", "")).upper()
    purpose = str(finding.get("usage_purpose", "")).lower()

    if any(part in file_name for part in FRAME_KEY_FILE_PARTS):
        return "frame_key"
    if purpose in INTEGRITY_PURPOSES or primitive in HASH_PRIMITIVES:
        return "integrity"
    if primitive in ENCRYPTION_PRIMITIVES:
        return "encryption"
    return UNASSIGNED


def by_layer(findings: list, project: str | None = None) -> dict:
    """Group findings by layer. With project set, only that project's findings are used."""
    groups = {name: [] for name in (*LAYERS, UNASSIGNED)}
    for finding in findings:
        if project is not None and finding.get("project") != project:
            continue
        groups[layer_of(finding)].append(finding)
    return groups


def layer_counts(findings: list, project: str | None = None) -> dict:
    """Number of findings per layer (every layer is present, also with 0)."""
    return {name: len(items) for name, items in by_layer(findings, project).items()}
