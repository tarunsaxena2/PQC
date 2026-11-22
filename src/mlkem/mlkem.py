"""
ML-KEM (FIPS 203): key generation, encapsulation, decapsulation. Educational, pure Python.

    ek, dk = keygen()                  # ek 1184 bytes, dk 2400 bytes for ML-KEM-768
    K, c   = encaps(ek)                # K: 32-byte shared secret, c: 1088-byte ciphertext
    K2     = decaps(dk, c)             # K2 == K

NOT for production: this code is not constant-time and has had no side-channel review. Use a vetted
library (liboqs, OpenSSL 3.5+, BouncyCastle) for real systems.
"""
import hashlib
import hmac
import os

from . import kpke
from .codec import byte_decode, byte_encode
from .params import ML_KEM_768


def _g(x):
    d = hashlib.sha3_512(x).digest()
    return d[:32], d[32:]


def _h(x):
    return hashlib.sha3_256(x).digest()


def _j(x):
    return hashlib.shake_256(x).digest(32)


# ---------- internal algorithms (deterministic, take the randomness as input; Alg 16-18) ----------

def keygen_internal(p, d, z):
    ek, dk_pke = kpke.keygen(p, d)
    return ek, dk_pke + ek + _h(ek) + z


def encaps_internal(p, ek, m):
    k_secret, r = _g(m + _h(ek))
    return k_secret, kpke.encrypt(p, ek, m, r)


def decaps_internal(p, dk, c):
    k = p.k
    dk_pke = dk[:384 * k]
    ek = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m = kpke.decrypt(p, dk_pke, c)
    k_secret, r = _g(m + h)
    k_reject = _j(z + c)                          # implicit rejection key
    c_check = kpke.encrypt(p, ek, m, r)
    return k_secret if hmac.compare_digest(c, c_check) else k_reject


# ---------- input checks (FIPS 203, Section 7.2 and 7.3) ----------

def check_ek(p, ek):
    """Length check and modulus check: every 12-bit value must already be < q."""
    if not isinstance(ek, (bytes, bytearray)) or len(ek) != p.ek_size:
        raise ValueError("%s encapsulation key must be %d bytes" % (p.name, p.ek_size))
    for i in range(p.k):
        chunk = bytes(ek[384 * i:384 * (i + 1)])
        if byte_encode(byte_decode(chunk, 12), 12) != chunk:
            raise ValueError("encapsulation key failed the modulus check")


def check_dk(p, dk):
    """Length check and hash check: H(ek inside dk) must equal the stored hash."""
    if not isinstance(dk, (bytes, bytearray)) or len(dk) != p.dk_size:
        raise ValueError("%s decapsulation key must be %d bytes" % (p.name, p.dk_size))
    k = p.k
    if _h(bytes(dk[384 * k:768 * k + 32])) != bytes(dk[768 * k + 32:768 * k + 64]):
        raise ValueError("decapsulation key failed the hash check")


# ---------- public API ----------

def keygen(params=ML_KEM_768, seed=None):
    """Returns (ek, dk). seed: optional 64 bytes (d || z) for reproducible tests; default is os.urandom."""
    if seed is None:
        seed = os.urandom(64)
    if len(seed) != 64:
        raise ValueError("seed must be 64 bytes (d || z)")
    return keygen_internal(params, bytes(seed[:32]), bytes(seed[32:]))


def encaps(ek, params=ML_KEM_768, m=None):
    """Returns (shared_secret, ciphertext). m: optional 32 bytes for reproducible tests."""
    ek = bytes(ek)
    check_ek(params, ek)
    if m is None:
        m = os.urandom(32)
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")
    return encaps_internal(params, ek, bytes(m))


def decaps(dk, c, params=ML_KEM_768):
    """Returns the 32-byte shared secret. A tampered ciphertext does not raise: it returns a different key
    (implicit rejection), which is what FIPS 203 requires."""
    dk, c = bytes(dk), bytes(c)
    check_dk(params, dk)
    if len(c) != params.ct_size:
        raise ValueError("%s ciphertext must be %d bytes" % (params.name, params.ct_size))
    return decaps_internal(params, dk, c)
