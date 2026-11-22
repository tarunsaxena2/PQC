"""Week 1, Day 1: ML-KEM (FIPS 203) in src/mlkem.

Layers of evidence:
  1. FIPS 203 sizes and the maths building blocks (NTT against schoolbook multiplication).
  2. Round trips, determinism, implicit rejection, input checks.
  3. Cross-check against the `cryptography` package (OpenSSL), skipped if it has no ML-KEM.
  4. NIST ACVP vectors, skipped until the files are in tests/data/acvp/ (see tests/data/acvp/README.md).
"""
import json
import os
import random

import pytest

from src.mlkem import (ML_KEM_1024, ML_KEM_512, ML_KEM_768, PARAMS, check_dk, check_ek, decaps, encaps,
                       keygen)
from src.mlkem.codec import byte_decode, byte_encode, compress, decompress
from src.mlkem.ntt import ZETAS, inv_ntt, multiply_ntts, ntt
from src.mlkem.params import Q

ALL = (ML_KEM_512, ML_KEM_768, ML_KEM_1024)
SEED = bytes(range(64))
HERE = os.path.dirname(os.path.abspath(__file__))


# ---------- 1. sizes and building blocks ----------

# FIPS 203, Table 3: (ek, dk, ciphertext) in bytes.
SIZES = {"ML-KEM-512": (800, 1632, 768), "ML-KEM-768": (1184, 2400, 1088), "ML-KEM-1024": (1568, 3168, 1568)}


@pytest.mark.parametrize("p", ALL, ids=lambda p: p.name)
def test_sizes_match_fips_203(p):
    ek, dk = keygen(p, seed=SEED)
    K, c = encaps(ek, p)
    assert (len(ek), len(dk), len(c)) == SIZES[p.name]
    assert (p.ek_size, p.dk_size, p.ct_size) == SIZES[p.name]
    assert len(K) == 32


def test_first_zeta_is_1729():
    assert ZETAS[1] == 1729            # 17^64 mod 3329, the well-known first twiddle factor


def _schoolbook(a, b):
    """Negacyclic convolution: multiplication in Z_q[X]/(X^256 + 1)."""
    out = [0] * 256
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < 256:
                out[i + j] += x * y
            else:
                out[i + j - 256] -= x * y
    return [v % Q for v in out]


def test_ntt_multiplication_equals_schoolbook():
    rng = random.Random(1)
    for _ in range(3):
        a = [rng.randrange(Q) for _ in range(256)]
        b = [rng.randrange(Q) for _ in range(256)]
        assert inv_ntt(multiply_ntts(ntt(a), ntt(b))) == _schoolbook(a, b)


def test_ntt_round_trip():
    rng = random.Random(2)
    a = [rng.randrange(Q) for _ in range(256)]
    assert inv_ntt(ntt(a)) == a


@pytest.mark.parametrize("d", [1, 4, 5, 10, 11, 12])
def test_byte_encode_decode_round_trip(d):
    rng = random.Random(d)
    top = Q if d == 12 else (1 << d)
    f = [rng.randrange(top) for _ in range(256)]
    assert byte_decode(byte_encode(f, d), d) == f


@pytest.mark.parametrize("d", [1, 4, 5, 10, 11])
def test_compression_error_is_small(d):
    bound = (Q + (1 << d)) // (1 << (d + 1))          # ceil(q / 2^(d+1))
    for x in range(Q):
        back = decompress(compress([x], d), d)[0]
        diff = min((x - back) % Q, (back - x) % Q)
        assert diff <= bound


# ---------- 2. behaviour ----------

@pytest.mark.parametrize("p", ALL, ids=lambda p: p.name)
def test_round_trip_many(p):
    for _ in range(5):
        ek, dk = keygen(p)
        K, c = encaps(ek, p)
        assert decaps(dk, c, p) == K


def test_keygen_is_deterministic_from_seed():
    assert keygen(ML_KEM_768, seed=SEED) == keygen(ML_KEM_768, seed=SEED)
    assert keygen(ML_KEM_768, seed=SEED) != keygen(ML_KEM_768, seed=bytes(64))


def test_encaps_is_deterministic_from_m():
    ek, _ = keygen(ML_KEM_768, seed=SEED)
    assert encaps(ek, m=bytes(32)) == encaps(ek, m=bytes(32))
    assert encaps(ek) != encaps(ek)                     # random m: different every time


def test_tampered_ciphertext_gives_a_different_key_not_an_error():
    ek, dk = keygen(ML_KEM_768, seed=SEED)
    K, c = encaps(ek)
    bad = bytearray(c)
    bad[10] ^= 1
    K_bad = decaps(dk, bytes(bad))
    assert K_bad != K and len(K_bad) == 32
    assert decaps(dk, bytes(bad)) == K_bad              # implicit rejection is deterministic


def test_wrong_secret_key_gives_a_different_key():
    ek, _ = keygen(ML_KEM_768, seed=SEED)
    _, other_dk = keygen(ML_KEM_768, seed=bytes([1]) * 64)
    K, c = encaps(ek)
    assert decaps(other_dk, c) != K


def test_wrong_sizes_are_rejected():
    ek, dk = keygen(ML_KEM_768, seed=SEED)
    K, c = encaps(ek)
    with pytest.raises(ValueError):
        encaps(ek[:-1])
    with pytest.raises(ValueError):
        decaps(dk[:-1], c)
    with pytest.raises(ValueError):
        decaps(dk, c[:-1])
    with pytest.raises(ValueError):
        keygen(ML_KEM_768, seed=b"short")


def test_modulus_check_rejects_out_of_range_key():
    ek, _ = keygen(ML_KEM_768, seed=SEED)
    bad = bytearray(ek)
    bad[0], bad[1] = 0xFF, 0xFF                          # first 12-bit coefficient becomes 4095 >= q
    with pytest.raises(ValueError):
        check_ek(ML_KEM_768, bytes(bad))
    with pytest.raises(ValueError):
        encaps(bytes(bad))


def test_hash_check_rejects_corrupted_decapsulation_key():
    _, dk = keygen(ML_KEM_768, seed=SEED)
    bad = bytearray(dk)
    bad[-40] ^= 1                                        # inside the stored H(ek)
    with pytest.raises(ValueError):
        check_dk(ML_KEM_768, bytes(bad))


# ---------- 3. cross-check with `cryptography` (OpenSSL) ----------

def _reference():
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError:
        pytest.skip("installed cryptography has no ML-KEM")
    if not backend.mlkem_supported():              # e.g. the Windows wheel's bundled OpenSSL
        pytest.skip("this cryptography build's OpenSSL has no ML-KEM")
    return mlkem


@pytest.mark.parametrize("name,attr,p", [("768", "MLKEM768PrivateKey", ML_KEM_768),
                                         ("1024", "MLKEM1024PrivateKey", ML_KEM_1024)])
def test_matches_openssl_via_cryptography(name, attr, p):
    ref = getattr(_reference(), attr)
    for i in range(3):
        seed = bytes([i + 7]) * 32 + bytes([i + 99]) * 32
        ref_key = ref.from_seed_bytes(seed)
        ek, dk = keygen(p, seed=seed)
        assert ek == ref_key.public_key().public_bytes_raw()          # same key from the same seed
        K, c = encaps(ek, p)
        assert ref_key.decapsulate(c) == K                            # mine -> reference
        ref_K, ref_c = ref_key.public_key().encapsulate()
        assert decaps(dk, ref_c, p) == ref_K                          # reference -> mine
        bad = bytearray(c)
        bad[3] ^= 0x40
        assert decaps(dk, bytes(bad), p) == ref_key.decapsulate(bytes(bad))   # same rejection key


# ---------- 4. NIST ACVP vectors (optional until the files are added) ----------

ACVP = os.path.join(HERE, "data", "acvp")


def _load(folder):
    base = os.path.join(ACVP, folder)
    if not os.path.isdir(base):
        pytest.skip("ACVP files not found in tests/data/acvp/%s" % folder)
    with open(os.path.join(base, "prompt.json")) as fh:
        prompt = json.load(fh)
    with open(os.path.join(base, "expectedResults.json")) as fh:
        expected = json.load(fh)
    exp = {(g["tgId"], t["tcId"]): t for g in expected["testGroups"] for t in g["tests"]}
    return prompt, exp


def test_acvp_keygen():
    prompt, exp = _load("ML-KEM-keyGen-FIPS203")
    n = 0
    for g in prompt["testGroups"]:
        p = PARAMS[g["parameterSet"]]
        for t in g["tests"]:
            want = exp[(g["tgId"], t["tcId"])]
            ek, dk = keygen(p, seed=bytes.fromhex(t["d"]) + bytes.fromhex(t["z"]))
            assert ek.hex().upper() == want["ek"].upper()
            assert dk.hex().upper() == want["dk"].upper()
            n += 1
    assert n > 0


def test_acvp_encaps_decaps():
    prompt, exp = _load("ML-KEM-encapDecap-FIPS203")
    n = 0
    for g in prompt["testGroups"]:
        p = PARAMS[g["parameterSet"]]
        function = g.get("function", "")
        for t in g["tests"]:
            want = exp[(g["tgId"], t["tcId"])]
            if function == "encapsulation" and "m" in t:
                K, c = encaps(bytes.fromhex(t["ek"]), p, m=bytes.fromhex(t["m"]))
                assert c.hex().upper() == want["c"].upper()
                assert K.hex().upper() == want["k"].upper()
                n += 1
            elif function == "decapsulation" and "c" in t:
                dk = bytes.fromhex(t.get("dk") or g["dk"])
                K = decaps(dk, bytes.fromhex(t["c"]), p)
                assert K.hex().upper() == want["k"].upper()
                n += 1
    assert n > 0
