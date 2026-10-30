"""Tests for pqc_stego/hybrid.py (Phase 2, Week 2, Day 1): round trip, sizes, tamper, wrong key."""
import pytest

from pqc_stego import hybrid
from src import pqc_advisor

MESSAGE = "HELLO QUANTUM \u0939\u093f\u0928\u094d\u0926\u0940".encode("utf-8")


@pytest.fixture(scope="module")
def keys():
    return hybrid.keygen()


def test_key_sizes_match_fips_203_and_the_advisor(keys):
    ek, dk = keys
    sizes = pqc_advisor.sizes_for("ML-KEM-768")
    assert (len(ek), len(dk)) == (hybrid.EK_BYTES, hybrid.DK_BYTES) == (sizes["public_key"], sizes["secret_key"])
    assert hybrid.KEM_CT_BYTES == sizes["ciphertext"]
    assert hybrid.OVERHEAD_BYTES == pqc_advisor.hybrid_overhead_bytes() == 1116


def test_round_trip(keys):
    ek, dk = keys
    blob = hybrid.encrypt(ek, MESSAGE)
    assert len(blob) == len(MESSAGE) + hybrid.OVERHEAD_BYTES
    assert hybrid.decrypt(dk, blob) == MESSAGE


def test_empty_and_long_messages(keys):
    ek, dk = keys
    for msg in (b"", b"x" * 5000):
        assert hybrid.decrypt(dk, hybrid.encrypt(ek, msg)) == msg


def test_two_encryptions_of_the_same_message_differ(keys):
    ek, _ = keys
    assert hybrid.encrypt(ek, MESSAGE) != hybrid.encrypt(ek, MESSAGE)


def test_every_part_of_the_blob_is_protected(keys):
    """Flip one bit in the KEM ciphertext, the nonce, the body and the tag: all must fail."""
    ek, dk = keys
    blob = hybrid.encrypt(ek, MESSAGE)
    positions = [0, hybrid.KEM_CT_BYTES - 1, hybrid.KEM_CT_BYTES, hybrid.KEM_CT_BYTES + hybrid.NONCE_BYTES,
                 len(blob) - hybrid.TAG_BYTES - 1, len(blob) - 1]
    for pos in positions:
        bad = bytearray(blob)
        bad[pos] ^= 0x01
        with pytest.raises(hybrid.HybridError):
            hybrid.decrypt(dk, bytes(bad))


def test_truncated_and_extended_blobs_fail(keys):
    ek, dk = keys
    blob = hybrid.encrypt(ek, MESSAGE)
    for bad in (blob[:-1], blob + b"\x00", blob[:hybrid.OVERHEAD_BYTES - 1], b""):
        with pytest.raises(hybrid.HybridError):
            hybrid.decrypt(dk, bad)


def test_wrong_receiver_key_fails(keys):
    ek, _ = keys
    _, other_dk = hybrid.keygen()
    with pytest.raises(hybrid.HybridError):
        hybrid.decrypt(other_dk, hybrid.encrypt(ek, MESSAGE))


def test_associated_data_is_checked(keys):
    ek, dk = keys
    blob = hybrid.encrypt(ek, MESSAGE, aad=b"frame-header-1")
    assert hybrid.decrypt(dk, blob, aad=b"frame-header-1") == MESSAGE
    with pytest.raises(hybrid.HybridError):
        hybrid.decrypt(dk, blob, aad=b"frame-header-2")


def test_bad_key_sizes_and_types_are_rejected(keys):
    ek, dk = keys
    with pytest.raises(hybrid.HybridError):
        hybrid.encrypt(ek[:-1], MESSAGE)
    with pytest.raises(hybrid.HybridError):
        hybrid.decrypt(dk[:-1], b"\x00" * 2000)
    with pytest.raises(TypeError):
        hybrid.encrypt(ek, "text, not bytes")


def test_hex_form_round_trips_and_rejects_garbage(keys):
    ek, dk = keys
    blob = hybrid.encrypt(ek, MESSAGE)
    assert hybrid.from_hex(hybrid.to_hex(blob)) == blob
    with pytest.raises(hybrid.HybridError):
        hybrid.from_hex("zz")
    with pytest.raises(hybrid.HybridError):
        hybrid.from_hex("abc")
