"""
hybrid.py - HybridKEM: X25519 + ML-KEM-768. The target of the Level B migration patches (RSA / ECDH key exchange).

Why hybrid: the shared key stays safe if EITHER part holds. If a quantum computer breaks X25519, ML-KEM still
protects it; if a flaw is found in the new ML-KEM, X25519 still protects it.

    ek = ek_mlkem (1184) || pk_x25519 (32)             1216 bytes   public, sent to the other side
    dk = dk_mlkem (2400) || sk_x25519 (32)             2432 bytes   secret
    ct = ct_mlkem (1088) || ephemeral_pk_x25519 (32)   1120 bytes   sent back
    K  = SHA3-256( LABEL || ss_mlkem || ss_x25519 || ct_mlkem || ct_x25519 || pk_x25519 )     32 bytes

K is derived from BOTH shared secrets, and the ciphertexts and the receiver's X25519 public key are hashed in too,
which ties the key to this exact exchange. Every field has a fixed length, so the concatenation is unambiguous.

This combiner follows the general shape of the hybrid-KEM designs under discussion (such as X-Wing) but it is NOT any
standardised construction. Educational, like the rest of src/mlkem: not constant-time, not for production.
X25519 comes from the `cryptography` package; ML-KEM is this repository's own implementation.
"""
import hashlib
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from . import mlkem
from .params import ML_KEM_768

LABEL = b"PQC-Migration-Advisor/hybrid-kem/X25519+ML-KEM-768/v1"
_P = ML_KEM_768
_X = 32                                             # X25519 keys, shared secrets and "ciphertexts" are 32 bytes

EK_SIZE = _P.ek_size + _X                           # 1216
DK_SIZE = _P.dk_size + _X                           # 2432
CT_SIZE = _P.ct_size + _X                           # 1120
SS_SIZE = 32
SEED_SIZE = 64 + _X                                 # d || z for ML-KEM, then the X25519 secret key


def combine(ss_mlkem, ss_x25519, ct_mlkem, ct_x25519, pk_x25519):
    """The key derivation: SHA3-256 over the label, both shared secrets, both ciphertexts and the receiver's X25519 key."""
    sizes = ((ss_mlkem, 32), (ss_x25519, _X), (ct_mlkem, _P.ct_size), (ct_x25519, _X), (pk_x25519, _X))
    for value, size in sizes:
        if len(value) != size:
            raise ValueError("combine: expected a %d-byte field, got %d" % (size, len(value)))
    return hashlib.sha3_256(LABEL + ss_mlkem + ss_x25519 + ct_mlkem + ct_x25519 + pk_x25519).digest()


def _raw_public(private_key):
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _raw_private(private_key):
    return private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _dh(private_key, peer_public_bytes):
    """X25519 shared secret. Raises ValueError if the peer key is a low-order point (all-zero result)."""
    return private_key.exchange(X25519PublicKey.from_public_bytes(peer_public_bytes))


class HybridKEM:
    NAME = "X25519+ML-KEM-768"
    EK_SIZE, DK_SIZE, CT_SIZE, SS_SIZE = EK_SIZE, DK_SIZE, CT_SIZE, SS_SIZE

    @staticmethod
    def keygen(seed=None):
        """Returns (ek, dk). seed: optional 96 bytes (ML-KEM d || z, then the X25519 secret key), for tests."""
        if seed is None:
            seed = os.urandom(SEED_SIZE)
        if len(seed) != SEED_SIZE:
            raise ValueError("seed must be %d bytes" % SEED_SIZE)
        ek_m, dk_m = mlkem.keygen(_P, seed=bytes(seed[:64]))
        x_private = X25519PrivateKey.from_private_bytes(bytes(seed[64:]))
        return ek_m + _raw_public(x_private), dk_m + _raw_private(x_private)

    @staticmethod
    def encaps(ek, eph_seed=None, m=None):
        """Returns (shared_secret, ciphertext). eph_seed (32 bytes) and m (32 bytes) are only for reproducible tests."""
        ek = bytes(ek)
        if len(ek) != EK_SIZE:
            raise ValueError("%s encapsulation key must be %d bytes" % (HybridKEM.NAME, EK_SIZE))
        ek_m, pk_x = ek[:_P.ek_size], ek[_P.ek_size:]
        ss_m, ct_m = mlkem.encaps(ek_m, _P, m=m)                       # includes the ML-KEM key checks
        eph = X25519PrivateKey.generate() if eph_seed is None else X25519PrivateKey.from_private_bytes(bytes(eph_seed))
        ct_x = _raw_public(eph)                                        # the X25519 "ciphertext" is the ephemeral public key
        ss_x = _dh(eph, pk_x)
        return combine(ss_m, ss_x, ct_m, ct_x, pk_x), ct_m + ct_x

    @staticmethod
    def decaps(dk, ct):
        """Returns the 32-byte shared secret. A tampered ML-KEM part gives a different key (implicit rejection);
        an invalid X25519 point raises ValueError."""
        dk, ct = bytes(dk), bytes(ct)
        if len(dk) != DK_SIZE:
            raise ValueError("%s decapsulation key must be %d bytes" % (HybridKEM.NAME, DK_SIZE))
        if len(ct) != CT_SIZE:
            raise ValueError("%s ciphertext must be %d bytes" % (HybridKEM.NAME, CT_SIZE))
        dk_m, sk_x = dk[:_P.dk_size], dk[_P.dk_size:]
        ct_m, ct_x = ct[:_P.ct_size], ct[_P.ct_size:]
        x_private = X25519PrivateKey.from_private_bytes(sk_x)
        ss_m = mlkem.decaps(dk_m, ct_m, _P)
        ss_x = _dh(x_private, ct_x)
        return combine(ss_m, ss_x, ct_m, ct_x, _raw_public(x_private))
