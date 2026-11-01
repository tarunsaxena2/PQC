"""frame_select_v2: 256-bit key, every frame reachable (Week 3, Day 1). No pinned project needed."""
import pytest

from pqc_stego import frame_select_v2 as f2


def test_deterministic_distinct_sorted_in_range():
    key = f2.new_key()
    a = f2.select_indices(key, 1000, 60)
    assert a == f2.select_indices(key, 1000, 60)
    assert a == sorted(set(a)) and len(a) == 60 and a[0] >= 0 and a[-1] < 1000


def test_different_keys_give_different_selections():
    assert f2.select_indices(f2.new_key(), 1000) != f2.select_indices(f2.new_key(), 1000)


def test_key_is_32_random_bytes():
    keys = {f2.new_key() for _ in range(20)}
    assert len(keys) == 20 and all(len(k) == 32 for k in keys)


def test_frames_beyond_255_are_reachable():
    """The pinned selector can never pick a frame >= 256. v2 must."""
    assert max(f2.select_indices(f2.new_key(), 100000, 60)) > 255


def test_every_position_is_reachable():
    seen = set()
    for _ in range(300):
        seen.update(f2.select_indices(f2.new_key(), 20, 5))
    assert seen == set(range(20))


def test_positions_are_roughly_uniform():
    """4000 draws over 10 positions: each position within +-25% of the expected 400 (a loose bias check)."""
    counts = [0] * 10
    for _ in range(800):
        for i in f2.select_indices(f2.new_key(), 10, 5):
            counts[i] += 1
    assert all(300 <= c <= 500 for c in counts), counts


def test_short_video_uses_every_frame():
    assert f2.select_indices(f2.new_key(), 7, 60) == list(range(7))


@pytest.mark.parametrize("bad_key", [b"", b"x" * 31, b"x" * 33, "x" * 32, None])
def test_wrong_key_length_or_type_is_rejected(bad_key):
    with pytest.raises(ValueError):
        f2.select_indices(bad_key, 100)


def test_bad_sizes_are_rejected():
    with pytest.raises(ValueError):
        f2.select_indices(f2.new_key(), 0)
    with pytest.raises(ValueError):
        f2.select_indices(f2.new_key(), 10, 0)
