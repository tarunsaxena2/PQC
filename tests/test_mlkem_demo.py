"""Week 1, Day 3: mlkem_demo() returns sizes, timings, the match flag, and never a full secret."""
import json

import pytest

from src.mlkem import ML_KEM_1024, ML_KEM_512, ML_KEM_768, decaps, encaps, keygen, mlkem_demo

SEED = bytes(range(64))
M = bytes(range(32))
TABLE_3 = {"ML-KEM-512": (800, 1632, 768), "ML-KEM-768": (1184, 2400, 1088), "ML-KEM-1024": (1568, 3168, 1568)}


def test_default_is_ml_kem_768_with_fips_203_sizes():
    r = mlkem_demo()
    assert r["algorithm"] == "ML-KEM-768"
    assert r["sizes_bytes"] == {"encapsulation_key": 1184, "decapsulation_key": 2400,
                                "ciphertext": 1088, "shared_secret": 32}


@pytest.mark.parametrize("p", [ML_KEM_512, ML_KEM_768, ML_KEM_1024], ids=lambda p: p.name)
def test_sizes_for_every_parameter_set(p):
    s = mlkem_demo(p)["sizes_bytes"]
    assert (s["encapsulation_key"], s["decapsulation_key"], s["ciphertext"]) == TABLE_3[p.name]


def test_secrets_match_and_the_demo_is_random_each_time():
    a, b = mlkem_demo(), mlkem_demo()
    assert a["shared_secret_match"] is True and b["shared_secret_match"] is True
    assert a["preview"]["shared_secret_bob"] == a["preview"]["shared_secret_alice"]
    assert a["preview"]["shared_secret_bob"] != b["preview"]["shared_secret_bob"]


def test_timings_are_positive_numbers():
    t = mlkem_demo()["timings_ms"]
    assert set(t) == {"keygen", "encaps", "decaps"}
    assert all(isinstance(v, float) and v > 0 for v in t.values())


def test_no_full_secret_or_key_appears_in_the_output():
    ek, dk = keygen(seed=SEED)
    secret, ct = encaps(ek, m=M)
    out = json.dumps(mlkem_demo(seed=SEED, m=M))
    assert dk.hex() not in out and secret.hex() not in out
    assert ek.hex() not in out and ct.hex() not in out
    # only a short preview is shown: 8 bytes = 16 hex chars, then "..."
    assert dk.hex()[:16] + "..." in out
    assert dk.hex()[:17] not in out                 # nothing beyond the 8-byte preview


def test_preview_lengths_are_fixed_and_total_size_is_reported():
    p = mlkem_demo()["preview"]
    for item in p.values():
        assert item["hex"].endswith("...") and len(item["hex"]) == 16 + 3
    assert p["decapsulation_key"]["bytes"] == 2400 and p["shared_secret_alice"]["bytes"] == 32


def test_tampered_ciphertext_is_shown_to_give_a_different_secret():
    assert mlkem_demo()["tampered_ciphertext_gives_different_secret"] is True


def test_the_educational_warning_is_in_the_result():
    assert "not for production" in mlkem_demo()["warning"]
