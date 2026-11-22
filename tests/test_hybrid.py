"""Week 1, Day 4: HybridKEM (X25519 + ML-KEM-768) and its SHA3-256 combiner."""
import hashlib

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa: E402

from src.mlkem import ML_KEM_768, HybridKEM, decaps, encaps  # noqa: E402
from src.mlkem.hybrid import LABEL, combine  # noqa: E402

SEED = bytes(range(96))
EPH = bytes([9]) * 32
M = bytes(range(32))
EK_M = ML_KEM_768.ek_size            # 1184
CT_M = ML_KEM_768.ct_size            # 1088


def test_sizes():
    ek, dk = HybridKEM.keygen()
    K, ct = HybridKEM.encaps(ek)
    assert (len(ek), len(dk), len(ct), len(K)) == (1216, 2432, 1120, 32)
    assert (HybridKEM.EK_SIZE, HybridKEM.DK_SIZE, HybridKEM.CT_SIZE, HybridKEM.SS_SIZE) == (1216, 2432, 1120, 32)


def test_both_sides_get_the_same_key():
    for _ in range(3):
        ek, dk = HybridKEM.keygen()
        K, ct = HybridKEM.encaps(ek)
        assert HybridKEM.decaps(dk, ct) == K


def test_key_is_sha3_256_of_both_secrets_both_ciphertexts_and_the_x25519_key():
    """Rebuild the key by hand from the two primitives and compare."""
    ek, dk = HybridKEM.keygen(SEED)
    K, ct = HybridKEM.encaps(ek, eph_seed=EPH, m=M)
    ek_m, pk_x = ek[:EK_M], ek[EK_M:]
    ss_m, ct_m = encaps(ek_m, m=M)
    eph = X25519PrivateKey.from_private_bytes(EPH)
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(pk_x))
    ct_x = eph.public_key().public_bytes_raw()
    assert ct == ct_m + ct_x
    assert K == hashlib.sha3_256(LABEL + ss_m + ss_x + ct_m + ct_x + pk_x).digest()
    # and the receiver reaches it from its own side
    assert HybridKEM.decaps(dk, ct) == K


def test_regression_vector():
    """Fixed inputs give a fixed key. The expected values come from this implementation (not from NIST), so the test
    only catches accidental changes to the format or the combiner."""
    ek, dk = HybridKEM.keygen(SEED)
    K, ct = HybridKEM.encaps(ek, eph_seed=EPH, m=M)
    assert hashlib.sha3_256(ek).hexdigest() == "db9bdf5cd028c059982945dac9a6152c9d5e9ea26d91454735da57514f2095c2"
    assert hashlib.sha3_256(ct).hexdigest() == "d803a09f1a92d557e9316673422ae1489e5829210c70ca8bcded049af8eec064"
    assert K.hex() == "ebe9f441e59035712bd9bcc4f39f6505a144206db4b2cb1b8895322c90bb678c"


# ---------- the combiner ----------

A, B = bytes([1]) * 32, bytes([2]) * 32
CT_A, CT_B = bytes([3]) * CT_M, bytes([4]) * CT_M
X_A, X_B = bytes([5]) * 32, bytes([6]) * 32
PK_A, PK_B = bytes([7]) * 32, bytes([8]) * 32


def test_combiner_depends_on_the_ml_kem_secret():
    assert combine(A, B, CT_A, X_A, PK_A) != combine(bytes([0x11]) * 32, B, CT_A, X_A, PK_A)


def test_combiner_depends_on_the_x25519_secret():
    assert combine(A, B, CT_A, X_A, PK_A) != combine(A, bytes([0x11]) * 32, CT_A, X_A, PK_A)


def test_combiner_depends_on_both_ciphertexts_and_the_public_key():
    base = combine(A, B, CT_A, X_A, PK_A)
    assert base != combine(A, B, CT_B, X_A, PK_A)
    assert base != combine(A, B, CT_A, X_B, PK_A)
    assert base != combine(A, B, CT_A, X_A, PK_B)


def test_combiner_is_not_symmetric_in_the_two_secrets():
    assert combine(A, B, CT_A, X_A, PK_A) != combine(B, A, CT_A, X_A, PK_A)


def test_combined_key_is_not_either_secret_alone():
    K = combine(A, B, CT_A, X_A, PK_A)
    assert K not in (A, B)
    assert K != hashlib.sha3_256(A).digest() and K != hashlib.sha3_256(B).digest()


def test_combiner_rejects_wrong_field_lengths():
    with pytest.raises(ValueError):
        combine(A[:-1], B, CT_A, X_A, PK_A)
    with pytest.raises(ValueError):
        combine(A, B, CT_A[:-1], X_A, PK_A)


# ---------- behaviour ----------

def test_tampered_ml_kem_part_gives_a_different_key():
    ek, dk = HybridKEM.keygen(SEED)
    K, ct = HybridKEM.encaps(ek)
    bad = bytearray(ct)
    bad[7] ^= 1
    assert HybridKEM.decaps(dk, bytes(bad)) != K


def test_tampered_x25519_part_gives_a_different_key():
    ek, dk = HybridKEM.keygen(SEED)
    K, ct = HybridKEM.encaps(ek)
    bad = bytearray(ct)
    bad[-3] ^= 1
    assert HybridKEM.decaps(dk, bytes(bad)) != K


def test_wrong_decapsulation_key_gives_a_different_key():
    ek, _ = HybridKEM.keygen(SEED)
    _, other_dk = HybridKEM.keygen(bytes([5]) * 96)
    K, ct = HybridKEM.encaps(ek)
    assert HybridKEM.decaps(other_dk, ct) != K


def test_low_order_x25519_point_is_rejected():
    ek, dk = HybridKEM.keygen(SEED)
    _, ct = HybridKEM.encaps(ek)
    with pytest.raises(ValueError):
        HybridKEM.decaps(dk, ct[:CT_M] + bytes(32))          # all-zero X25519 public key


def test_wrong_sizes_are_rejected():
    ek, dk = HybridKEM.keygen(SEED)
    K, ct = HybridKEM.encaps(ek)
    with pytest.raises(ValueError):
        HybridKEM.encaps(ek[:-1])
    with pytest.raises(ValueError):
        HybridKEM.decaps(dk[:-1], ct)
    with pytest.raises(ValueError):
        HybridKEM.decaps(dk, ct[:-1])
    with pytest.raises(ValueError):
        HybridKEM.keygen(b"short")


def test_ml_kem_key_checks_still_apply():
    ek, _ = HybridKEM.keygen(SEED)
    bad = bytearray(ek)
    bad[0], bad[1] = 0xFF, 0xFF                              # first ML-KEM coefficient >= q
    with pytest.raises(ValueError):
        HybridKEM.encaps(bytes(bad))


def test_keygen_is_random_by_default_and_reproducible_with_a_seed():
    assert HybridKEM.keygen() != HybridKEM.keygen()
    assert HybridKEM.keygen(SEED) == HybridKEM.keygen(SEED)


def test_every_encapsulation_is_different():
    ek, _ = HybridKEM.keygen(SEED)
    assert HybridKEM.encaps(ek) != HybridKEM.encaps(ek)
