"""Round trip and tamper tests for pqc_stego/image_pqc.py on the pinned image project (Week 2, Day 4)."""
import numpy as np
import pytest
from PIL import Image

from pqc_stego import hybrid, image_pqc

pytestmark = pytest.mark.skipif(not (image_pqc.PINNED_IMAGE / "lsb_stego.py").exists(),
                                reason="pinned image project is not cloned in data/targets/")

MESSAGE = "HELLO QUANTUM \u0939\u093f\u0928\u094d\u0926\u0940"


@pytest.fixture(scope="module")
def keys():
    return hybrid.keygen()


@pytest.fixture()
def cover(tmp_path):
    path = tmp_path / "cover.png"
    rng = np.random.default_rng(7)
    Image.fromarray(rng.integers(0, 256, (120, 120, 3), dtype=np.uint8), "RGB").save(path)
    return path


def test_round_trip_with_the_pinned_lsb_functions(keys, cover, tmp_path):
    ek, dk = keys
    stego = tmp_path / "stego.png"
    hidden = image_pqc.embed(cover, MESSAGE, stego, ek)
    assert hidden == 2 * (len(MESSAGE.encode("utf-8")) + hybrid.OVERHEAD_BYTES)
    assert image_pqc.extract(stego, dk) == MESSAGE


def test_extraction_needs_no_key_and_gives_a_blob(keys, cover, tmp_path):
    ek, dk = keys
    stego = tmp_path / "stego.png"
    image_pqc.embed(cover, MESSAGE, stego, ek)
    blob = image_pqc.extract_blob(stego)
    assert len(blob) == len(MESSAGE.encode("utf-8")) + hybrid.OVERHEAD_BYTES
    assert hybrid.decrypt(dk, blob).decode("utf-8") == MESSAGE


def test_a_tampered_stego_image_fails_to_decrypt(keys, cover, tmp_path):
    """Flip the lowest bit of one colour value inside the hidden blob: decryption must refuse."""
    ek, dk = keys
    stego = tmp_path / "stego.png"
    image_pqc.embed(cover, MESSAGE, stego, ek)
    arr = np.array(Image.open(stego).convert("RGB"))
    flat = arr.reshape(-1)
    for position in (40, 5000, 8 * 1088 + 400):               # header end, KEM ciphertext, later body
        bad = flat.copy()
        bad[position] ^= 1
        tampered = tmp_path / f"t{position}.png"
        Image.fromarray(bad.reshape(arr.shape), "RGB").save(tampered)
        with pytest.raises(Exception) as caught:
            image_pqc.extract(tampered, dk)
        assert isinstance(caught.value, (hybrid.HybridError, ValueError))


def test_wrong_receiver_key_fails(keys, cover, tmp_path):
    ek, _ = keys
    _, other_dk = hybrid.keygen()
    stego = tmp_path / "stego.png"
    image_pqc.embed(cover, MESSAGE, stego, ek)
    with pytest.raises(hybrid.HybridError):
        image_pqc.extract(stego, other_dk)


def test_message_too_big_for_the_cover_is_refused(keys, tmp_path):
    ek, _ = keys
    small = tmp_path / "small.png"
    Image.fromarray(np.zeros((20, 20, 3), dtype=np.uint8), "RGB").save(small)
    assert image_pqc.capacity_bytes(small) == 0
    with pytest.raises(ValueError, match="holds 0 bytes"):
        image_pqc.embed(small, "x", tmp_path / "out.png", ek)


def test_capacity_is_exact(keys, cover, tmp_path):
    ek, dk = keys
    room = image_pqc.capacity_bytes(cover)
    assert room > 0
    stego = tmp_path / "full.png"
    image_pqc.embed(cover, "a" * room, stego, ek)
    assert image_pqc.extract(stego, dk) == "a" * room
    with pytest.raises(ValueError):
        image_pqc.embed(cover, "a" * (room + 1), tmp_path / "over.png", ek)


def test_lossy_output_format_is_refused_by_the_pinned_code(keys, cover, tmp_path):
    ek, _ = keys
    with pytest.raises(ValueError, match="lossy"):
        image_pqc.embed(cover, "x", tmp_path / "out.jpg", ek)


def test_missing_project_folder_gives_a_clear_error(keys, cover, tmp_path):
    ek, _ = keys
    with pytest.raises(FileNotFoundError, match="clone the pinned image project"):
        image_pqc.embed(cover, "x", tmp_path / "o.png", ek, project_dir=tmp_path / "nowhere")
