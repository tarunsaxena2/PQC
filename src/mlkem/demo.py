"""
demo.py - one full ML-KEM round (keygen, encaps, decaps) with sizes and timings, for the demo page
and the /mlkem/demo endpoint (Week 4).

Secret values are never returned in full: only the first few bytes as hex ("preview"), plus the total
length. That is enough to see that Alice's and Bob's secrets agree.
"""
import time

from .mlkem import decaps, encaps, keygen
from .params import ML_KEM_768

PREVIEW_BYTES = 8
WARNING = "Educational implementation: pure Python, not constant-time, not for production use."


def _preview(data):
    """First PREVIEW_BYTES bytes as hex, then '...'. Never the whole value."""
    return {"hex": data[:PREVIEW_BYTES].hex() + "...", "bytes": len(data)}


def _ms(start):
    return round((time.perf_counter() - start) * 1000, 3)


def mlkem_demo(params=ML_KEM_768, seed=None, m=None):
    """Run keygen, encaps and decaps once. seed (64 bytes) and m (32 bytes) are only for reproducible tests."""
    t = time.perf_counter()
    ek, dk = keygen(params, seed=seed)
    t_keygen = _ms(t)

    t = time.perf_counter()
    secret_bob, ct = encaps(ek, params, m=m)
    t_encaps = _ms(t)

    t = time.perf_counter()
    secret_alice = decaps(dk, ct, params)
    t_decaps = _ms(t)

    tampered = bytearray(ct)
    tampered[0] ^= 1                                   # flip one bit of the ciphertext
    rejected_secret = decaps(dk, bytes(tampered), params)

    return {
        "algorithm": params.name,
        "sizes_bytes": {
            "encapsulation_key": len(ek),
            "decapsulation_key": len(dk),
            "ciphertext": len(ct),
            "shared_secret": len(secret_alice),
        },
        "timings_ms": {"keygen": t_keygen, "encaps": t_encaps, "decaps": t_decaps},
        "shared_secret_match": secret_alice == secret_bob,
        "preview": {
            "encapsulation_key": _preview(ek),
            "decapsulation_key": _preview(dk),
            "ciphertext": _preview(ct),
            "shared_secret_bob": _preview(secret_bob),
            "shared_secret_alice": _preview(secret_alice),
        },
        "tampered_ciphertext_gives_different_secret": rejected_secret != secret_alice,
        "warning": WARNING,
    }
