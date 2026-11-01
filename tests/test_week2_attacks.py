"""Attack scripts of Phase 2 Week 2 (Vaibhav): R-channel break, toy Shor attack, PQC image attack.

Tests that need the pinned image project skip if data/targets/final-year-part1 is not cloned.
The Shor tests run the Aer simulator and are marked slow: python -m pytest -m slow -q
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PROJECT = ROOT / "data" / "targets" / "final-year-part1"
sys.path.insert(0, str(ROOT / "extras"))

needs_project = pytest.mark.skipif(not (PROJECT / "r_channel_stego.py").exists(),
                                   reason="pinned image project is not cloned in data/targets/")


@needs_project
def test_rchannel_every_drawn_key_is_8_bits_and_is_broken(tmp_path):
    sys.path.insert(0, str(PROJECT))
    import stego_attack_rchannel as rc
    from r_channel_stego import generate_small_keypair
    result = rc.survey(generate_small_keypair, 300)
    assert result["broken"] == result["draws"] == 300
    assert result["modulus_bit_lengths"] == [8]
    assert 128 <= result["smallest_n"] and result["largest_n"] < 256


@needs_project
def test_rchannel_break_on_a_real_stego_image(tmp_path):
    import numpy as np
    from PIL import Image
    sys.path.insert(0, str(PROJECT))
    import stego_attack_rchannel as rc
    from r_channel_stego import embed_r_channel, generate_small_keypair
    cover, stego = tmp_path / "c.png", tmp_path / "s.png"
    Image.fromarray(np.random.default_rng(3).integers(0, 256, (32, 32, 3), dtype=np.uint8), "RGB").save(cover)
    pub, _ = generate_small_keypair()
    embed_r_channel(str(cover), "HELLO QUANTUM", str(stego), pub)
    cipher = rc.read_red_channel(stego)
    assert rc.break_by_factoring(pub, cipher)[0] == "HELLO QUANTUM"
    assert rc.break_by_lookup(pub, cipher) == "HELLO QUANTUM"


@needs_project
def test_pqc_image_attack_extracts_but_cannot_decrypt(tmp_path):
    import attack_pqc_image as atk
    r = atk.run(PROJECT, tmp_path)
    assert r["extraction_works"] and r["blob_bytes"] == len("HELLO QUANTUM") + 1116
    assert r["rsa_modulus_in_blob"] is False and r["public_key_is_rsa_modulus"] is False
    assert r["wrong_key_decrypts"] is False
    assert r["tampered_decrypts"] is False
    assert r["receiver_reads_message"] is True
    assert r["pqc_changed"] > r["rsa_toy_changed"]          # the larger payload changes more colour values


@pytest.mark.slow
def test_shor_factors_n15_without_classical_factoring(monkeypatch):
    import stego_attack_image
    import stego_attack_toy
    monkeypatch.setattr(stego_attack_image, "factor_n",
                        lambda n: (_ for _ in ()).throw(AssertionError("classical factoring was called")))
    monkeypatch.setattr(stego_attack_toy, "factor_n", stego_attack_image.factor_n)
    p, q, attempts, ids = stego_attack_toy.shor_factor_n(15, attempts=10, save=False)
    assert (p, q) == (3, 5) and 1 <= attempts <= 10 and len(ids) == attempts


@pytest.mark.slow
def test_shor_factors_n21(monkeypatch):
    import stego_attack_toy
    p, q, _, _ = stego_attack_toy.shor_factor_n(21, attempts=10, save=False)
    assert (p, q) == (3, 7)


def test_shor_gives_up_cleanly_when_no_attempt_succeeds(monkeypatch):
    import stego_attack_toy
    import src.q1_shor as q1
    fake = {"id": "x", "result": {"factors_found": []}}
    monkeypatch.setattr(q1, "run_q1", lambda n, shots=1024: (fake, ""))
    with pytest.raises(RuntimeError, match="no factors"):
        stego_attack_toy.shor_factor_n(15, attempts=3, save=False)


def test_shor_result_that_does_not_multiply_to_n_is_rejected(monkeypatch):
    import stego_attack_toy
    import src.q1_shor as q1
    fake = {"id": "x", "result": {"factors_found": [{"factors": [3, 7], "shots": 10}]}}
    monkeypatch.setattr(q1, "run_q1", lambda n, shots=1024: (fake, ""))
    with pytest.raises(RuntimeError, match="does not multiply"):
        stego_attack_toy.shor_factor_n(15, attempts=1, save=False)


def test_image_attack_bits_limits(tmp_path, capsys):
    import stego_attack_image
    assert stego_attack_image.MIN_BITS == 16 and stego_attack_image.MAX_BITS == 96
