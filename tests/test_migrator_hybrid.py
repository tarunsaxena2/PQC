"""Week 3, Level B: the generated pqc_hybrid.py helper is the same construction as src/mlkem/hybrid.py (HybridKEM)."""
import pytest

pytest.importorskip("kyber_py")

from src.migrator.hybrid_helper import HYBRID_HELPER_SOURCE, SIZES  # noqa: E402
from src.mlkem.hybrid import HybridKEM  # noqa: E402


@pytest.fixture(scope="module")
def helper():
    ns = {}
    exec(compile(HYBRID_HELPER_SOURCE, "pqc_hybrid.py", "exec"), ns)          # the exact text that is written into user projects
    return ns


def test_sizes_match_the_documented_hybrid_sizes(helper):
    ek, dk = helper["generate_keypair"]()
    secret, ct = helper["kem_encapsulate"](ek)
    assert (len(ek), len(dk), len(ct), len(secret)) == (SIZES["ek"], SIZES["dk"], SIZES["ct"], 32)


def test_helper_round_trips_and_a_tampered_ciphertext_changes_the_secret(helper):
    ek, dk = helper["generate_keypair"]()
    secret, ct = helper["kem_encapsulate"](ek)
    assert helper["kem_decapsulate"](dk, ct) == secret
    tampered = bytes([ct[0] ^ 1]) + ct[1:]
    assert helper["kem_decapsulate"](dk, tampered) != secret


def test_helper_and_repository_hybridkem_interoperate_both_ways(helper):
    ek, dk = helper["generate_keypair"]()                                       # kyber-py + cryptography
    secret, ct = HybridKEM.encaps(ek)                                           # repository's own ML-KEM
    assert helper["kem_decapsulate"](dk, ct) == secret
    secret2, ct2 = helper["kem_encapsulate"](ek)
    assert HybridKEM.decaps(dk, ct2) == secret2


def test_encrypt_decrypt_bytes_and_integers_and_wrong_key_fails(helper):
    ek, dk = helper["generate_keypair"]()
    assert helper["kem_decrypt"](dk, helper["kem_encrypt"](ek, b"attack at dawn")) == b"attack at dawn"
    assert helper["kem_decrypt_int"](dk, helper["kem_encrypt_int"](ek, 2 ** 200 + 7)) == 2 ** 200 + 7
    _ek2, dk2 = helper["generate_keypair"]()
    with pytest.raises(Exception):
        helper["kem_decrypt"](dk2, helper["kem_encrypt"](ek, b"x"))


def test_a_key_of_the_wrong_size_is_refused(helper):
    with pytest.raises(ValueError, match="1216"):
        helper["kem_encapsulate"](b"\x00" * 1184)                               # a plain ML-KEM key is not a hybrid key
