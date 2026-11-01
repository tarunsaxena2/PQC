"""Attack on the PQC video variant and the pinned frame-selection flaw (Week 3, Day 3).

Tests that need the pinned video project skip if data/targets/steganography is not cloned.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PROJECT = ROOT / "data" / "targets" / "steganography"
sys.path.insert(0, str(ROOT / "extras"))

needs_project = pytest.mark.skipif(not (PROJECT / "xor_lsb.py").exists(),
                                   reason="pinned video project is not cloned in data/targets/")


@needs_project
def test_attack_finds_data_but_cannot_decrypt():
    import attack_pqc_video as atk
    r = atk.run(PROJECT, n_frames=300, trials=5)
    assert r["owner_decrypted"] == r["trials"]                              # the receiver always reads it back
    assert r["decrypt_with_attackers_own_key_failed"] == r["trials"]
    assert r["changed_bit_rejected"] == r["trials"]
    assert r["key_free_scan_found_all_data_frames"] == r["trials"]          # headers are plain: data IS found
    assert r["example"]["rsa_modulus_to_factor"] is False


@needs_project
def test_pinned_selector_never_passes_frame_255_but_v2_does():
    from pqc_stego import frame_select_v2
    sys.path.insert(0, str(PROJECT))
    import frame_selector
    names = [n for n in dir(frame_selector) if "select" in n and callable(getattr(frame_selector, n))]
    assert "sha256_select_indices" in names
    pinned = frame_selector.sha256_select_indices("password", 100000)
    assert max(pinned) <= 255
    assert max(frame_select_v2.select_indices(frame_select_v2.new_key(), 100000)) > 255


@needs_project
def test_scan_over_all_frames_not_just_the_first_256():
    import attack_pqc_video as atk
    r = atk.one_trial(PROJECT, 600, seed=3)
    assert r["max_selected_index"] > 255 and r["true_frames_found"] == r["selected"]
