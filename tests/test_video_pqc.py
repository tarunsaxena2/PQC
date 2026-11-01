"""Round trip and tamper tests for pqc_stego/video_pqc.py on the pinned video project (Week 3, Day 3)."""
import numpy as np
import pytest

from pqc_stego import frame_select_v2 as f2
from pqc_stego import hybrid, video_pqc

pytestmark = pytest.mark.skipif(not (video_pqc.PINNED_VIDEO / "xor_lsb.py").exists(),
                                reason="pinned video project is not cloned in data/targets/")

MESSAGE = "HELLO QUANTUM \u0939\u093f\u0928\u094d\u0926\u0940"


@pytest.fixture(scope="module")
def keys():
    return hybrid.keygen()


@pytest.fixture(scope="module")
def frames():
    rng = np.random.default_rng(11)
    return [rng.integers(0, 256, (48, 48, 3), dtype=np.uint8) for _ in range(300)]


def test_round_trip(keys, frames):
    ek, dk = keys
    key = f2.new_key()
    res = video_pqc.embed(frames, MESSAGE, ek, key)
    assert res["blob_bytes"] == len(MESSAGE.encode("utf-8")) + hybrid.OVERHEAD_BYTES
    assert len(res["selected"]) == 60
    assert video_pqc.extract(res["frames"], key, dk) == MESSAGE


def test_only_the_selected_frames_change_and_input_is_untouched(keys, frames):
    ek, _ = keys
    before = [f.copy() for f in frames]
    res = video_pqc.embed(frames, "x", ek, f2.new_key())
    assert all((a == b).all() for a, b in zip(before, frames))
    changed = {i for i, (a, b) in enumerate(zip(frames, res["frames"])) if not (a == b).all()}
    assert changed <= set(res["selected"])


def test_blob_is_found_without_the_kem_key(keys, frames):
    ek, dk = keys
    key = f2.new_key()
    res = video_pqc.embed(frames, MESSAGE, ek, key)
    blob = video_pqc.extract_blob(res["frames"], key)
    assert len(blob) == res["blob_bytes"]
    assert hybrid.decrypt(dk, blob, video_pqc.AAD).decode("utf-8") == MESSAGE


def test_a_changed_bit_in_any_selected_frame_fails(keys, frames):
    ek, dk = keys
    key = f2.new_key()
    res = video_pqc.embed(frames, MESSAGE, ek, key)
    for position in (0, 7, len(res["selected"]) - 1):
        bad = list(res["frames"])
        i = res["selected"][position]
        f = bad[i].copy()
        f.reshape(-1)[30] ^= 1                      # a payload bit (the header is the first 16 values)
        bad[i] = f
        with pytest.raises(hybrid.HybridError):
            video_pqc.extract(bad, key, dk)


def test_wrong_frame_key_fails(keys, frames):
    ek, dk = keys
    res = video_pqc.embed(frames, MESSAGE, ek, f2.new_key())
    with pytest.raises(hybrid.HybridError):
        video_pqc.extract(res["frames"], f2.new_key(), dk)


def test_wrong_kem_key_fails(keys, frames):
    ek, _ = keys
    key = f2.new_key()
    res = video_pqc.embed(frames, MESSAGE, ek, key)
    with pytest.raises(hybrid.HybridError):
        video_pqc.extract(res["frames"], key, hybrid.keygen()[1])


def test_frames_beyond_255_carry_data_for_some_key(keys, frames):
    ek, dk = keys
    for _ in range(30):
        key = f2.new_key()
        res = video_pqc.embed(frames, "late", ek, key)
        assert video_pqc.extract(res["frames"], key, dk) == "late"
        if max(res["selected"]) > 255:
            return
    pytest.fail("no key out of 30 used a frame above 255")


def test_short_video_and_too_small_frames(keys):
    ek, dk = keys
    rng = np.random.default_rng(5)
    few = [rng.integers(0, 256, (48, 48, 3), dtype=np.uint8) for _ in range(5)]
    key = f2.new_key()
    res = video_pqc.embed(few, "five frames", ek, key)
    assert res["selected"] == [0, 1, 2, 3, 4]
    assert video_pqc.extract(res["frames"], key, dk) == "five frames"
    tiny = [np.zeros((8, 8, 3), dtype=np.uint8) for _ in range(5)]
    with pytest.raises(ValueError):
        video_pqc.embed(tiny, "too big for these frames", ek, key)
