"""hybrid.py - ML-KEM-768 + HKDF-SHA256 + AES-256-GCM (Phase 2, Week 2, Day 1).

One message, one fresh key. The blob layout (see data/pqc_recommendations.json, hybrid_blob):

    [ KEM ciphertext 1088 B ][ GCM nonce 12 B ][ GCM ciphertext + tag (len(message) + 16) B ]

    keygen()                      -> (encapsulation_key 1184 B, decapsulation_key 2400 B)
    encrypt(ek, message, aad=b"") -> blob (bytes)
    decrypt(dk, blob,    aad=b"") -> message (bytes); raises HybridError if anything was changed
    to_hex(blob) / from_hex(text) -> text form, for the pinned LSB functions that hide text

How it works: ML-KEM encapsulates a random 32-byte shared secret to the receiver's key. HKDF-SHA256
turns it into the AES-256 key; the KEM ciphertext is part of the HKDF info, so the AES key is tied to
this exact ciphertext. AES-GCM encrypts and adds a 16-byte tag. A changed byte anywhere in the blob
(or in aad) makes decrypt fail. ML-KEM uses implicit rejection: a changed KEM ciphertext does not raise
inside ML-KEM, it gives a different secret, so the failure shows up as a GCM tag failure.

Limits: kyber-py is a pure-Python teaching library, not hardened or constant-time; production needs
liboqs-python. The receiver's decapsulation key is never put in a blob. Message length is not hidden.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768
import os

EK_BYTES = 1184
DK_BYTES = 2400
KEM_CT_BYTES = 1088
NONCE_BYTES = 12
TAG_BYTES = 16
OVERHEAD_BYTES = KEM_CT_BYTES + NONCE_BYTES + TAG_BYTES      # 1116
HKDF_LABEL = b"pqc-stego/v1/aes-256-gcm"


class HybridError(ValueError):
    """The blob is too short, was changed, or was made for another key."""


def keygen():
    """Return (encapsulation key, decapsulation key) for ML-KEM-768."""
    return ML_KEM_768.keygen()


def _aes_key(shared_secret: bytes, kem_ct: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_LABEL + kem_ct).derive(shared_secret)


def encrypt(ek: bytes, message: bytes, aad: bytes = b"") -> bytes:
    """Encrypt message for the holder of the key behind ek. Returns the blob."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    if len(ek) != EK_BYTES:
        raise HybridError(f"encapsulation key must be {EK_BYTES} bytes, not {len(ek)}")
    shared_secret, kem_ct = ML_KEM_768.encaps(ek)
    nonce = os.urandom(NONCE_BYTES)
    sealed = AESGCM(_aes_key(shared_secret, kem_ct)).encrypt(nonce, bytes(message), aad)
    return kem_ct + nonce + sealed


def decrypt(dk: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a blob. Raises HybridError if it is too short, changed, or for another key."""
    if len(dk) != DK_BYTES:
        raise HybridError(f"decapsulation key must be {DK_BYTES} bytes, not {len(dk)}")
    if len(blob) < OVERHEAD_BYTES:
        raise HybridError(f"blob is {len(blob)} bytes; the smallest valid blob is {OVERHEAD_BYTES}")
    kem_ct = blob[:KEM_CT_BYTES]
    nonce = blob[KEM_CT_BYTES:KEM_CT_BYTES + NONCE_BYTES]
    sealed = blob[KEM_CT_BYTES + NONCE_BYTES:]
    shared_secret = ML_KEM_768.decaps(dk, kem_ct)
    try:
        return AESGCM(_aes_key(shared_secret, kem_ct)).decrypt(nonce, sealed, aad)
    except InvalidTag as err:
        raise HybridError("authentication failed: the blob was changed or is for another key") from err


def to_hex(blob: bytes) -> str:
    """Text form of a blob (the pinned LSB functions hide text, not bytes)."""
    return bytes(blob).hex()


def from_hex(text: str) -> bytes:
    """Back from text. Raises HybridError if the text is not whole bytes of hex."""
    try:
        return bytes.fromhex(text)
    except ValueError as err:
        raise HybridError("not a valid hex blob") from err
