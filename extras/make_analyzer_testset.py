"""
make_analyzer_testset.py - build a labelled test set for the stego analyzer from OUR two projects (Week 4, Day 1).

Embedders are the PINNED ones, imported and not edited:
  LSB          lsb_stego.embed_lsb / rsa_lsb_stego.rsa_lsb_embed   (image project, bb6d944)
  XOR-LSB      xor_lsb.embed_bits_in_frame                          (video project, 4514806)
  R-channel    r_channel_stego.embed_r_channel                      (image project; NOT supported by the analyzer)
  RSA          rsa_utils.generate_keypair, and the toy keys of extras/stego_attack_toy.py (N = 15, 21)
  ML-KEM       pqc_stego.hybrid (ML-KEM-768 + AES-256-GCM), hidden as hex text like pqc_stego/image_pqc.py does

XOR-LSB images use the XOR mechanism of the video project's embedder with the wire format of the image project (32-bit
length + hex text); the video project's own per-frame format (16-bit length per slice, 60 frames) is out of scope for a
single-image analyzer.

Each case has a label in manifest.json: what the analyzer should answer. Private keys are never written by default; public keys are.
With --demo-keys the throwaway private keys of the RSA test images are written to demo_private_keys.json, so owner mode (the analyzer's
--private-key option and the page's private-key box) can be demonstrated. They are test keys made for these images only; never use them for anything else.

Usage (repo root):  python extras/make_analyzer_testset.py --out outputs/analyzer_testset
Generated files are not committed (they are outputs).
"""
import argparse
import json
import os
import random
import sys
from pathlib import Path

import numpy as np
from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

DEFAULT_IMAGE = ROOT / "data" / "targets" / "final-year-part1"
DEFAULT_VIDEO = ROOT / "data" / "targets" / "steganography"
SIZE = 200
MESSAGE = "HELLO QUANTUM"


def make_cover(path, kind="noise", seed=1, size=SIZE):
    """noise = random bytes (as the pinned demo uses); gradient = a smooth picture with light noise."""
    rng = np.random.default_rng(seed)
    if kind == "noise":
        arr = rng.integers(0, 256, (size, size, 3), dtype=np.uint8)
    else:
        y, x = np.mgrid[0:size, 0:size]
        base = np.stack([x * 255 / size, y * 255 / size, (x + y) * 127 / size], axis=-1)
        arr = np.clip(base + rng.normal(0, 3, base.shape), 0, 255).astype(np.uint8)
    Image.fromarray(arr).save(path)
    return str(path)


def xor_embed(cover_path, text, out_path, xor_lsb):
    """XOR-LSB mechanism of the video project's embedder; image-project wire format (32-bit length + text)."""
    arr = np.array(Image.open(cover_path).convert("RGB"))
    data = text.encode("utf-8")
    bits = [int(b) for b in format(len(data), "032b")] + [int(b) for byte in data for b in format(byte, "08b")]
    Image.fromarray(xor_lsb.embed_bits_in_frame(arr, bits, start=0)).save(out_path)


def generate(out_dir, image_project=DEFAULT_IMAGE, video_project=DEFAULT_VIDEO, seed=7, demo_keys=False) -> list:
    """Write the test images and manifest.json into out_dir. Returns the manifest (a list of cases)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for project in (image_project, video_project):
        if str(project) not in sys.path:
            sys.path.insert(0, str(project))
    from lsb_stego import embed_lsb
    from r_channel_stego import embed_r_channel, generate_small_keypair
    from rsa_lsb_stego import rsa_lsb_embed
    from rsa_utils import generate_keypair
    import xor_lsb
    from stego_attack_toy import encode, make_toy_keys
    from pqc_stego import hybrid

    random.seed(seed)
    noise = make_cover(out / "cover_noise.png", "noise", seed)
    grad = make_cover(out / "cover_gradient.png", "gradient", seed + 1)
    ek, _ = hybrid.keygen()
    blob_hex = hybrid.to_hex(hybrid.encrypt(ek, MESSAGE.encode()))
    cases = []
    privates = {}

    def add(name, group, expected, **extra):
        cases.append({"name": name, "file": f"{name}.png" if "file" not in extra else extra.pop("file"), "group": group,
                      "expected": expected, **extra})

    def exp(method="none", kind=None, status="unrecognised", modulus_bits=None, damaged=False, error=None):
        return {"status": status, "method": method, "cipher_kind": kind, "modulus_bits": modulus_bits, "damaged": damaged,
                "error": error}

    # ---- positive cases: made by our tools
    Image.open(noise).save(out / "clean_noise.png"); add("clean_noise", "clean", exp())
    Image.open(grad).save(out / "clean_gradient.png"); add("clean_gradient", "clean", exp())
    embed_lsb(noise, MESSAGE, str(out / "lsb_plaintext.png"))
    add("lsb_plaintext", "positive", exp("lsb", "plaintext", "recognised"), message=MESSAGE)
    for n in (15, 21):
        pub, _ = make_toy_keys(n)
        w = ((n.bit_length() + 7) // 8) * 2
        hex_text = "".join(format(pow(m, pub[0], n), f"0{w}x") for m in encode("HELLO", n))
        embed_lsb(noise, hex_text, str(out / f"lsb_rsa_toy{n}.png"))
        add(f"lsb_rsa_toy{n}", "positive", exp("lsb", "rsa_blocks", "recognised", n.bit_length()),
            public_key=[pub[0], n], message="HELLO", toy=True)
    for label, bits in (("32bit", 16), ("256bit", 128), ("512bit", 256)):
        pub, priv = generate_keypair(bits)
        privates[f"lsb_rsa_{label}"] = priv
        rsa_lsb_embed(grad, MESSAGE, str(out / f"lsb_rsa_{label}.png"), pub)
        add(f"lsb_rsa_{label}", "positive", exp("lsb", "rsa_blocks", "recognised", pub[1].bit_length()),
            public_key=[pub[0], pub[1]], message=MESSAGE)
    embed_lsb(grad, blob_hex, str(out / "lsb_mlkem.png"))
    add("lsb_mlkem", "positive", exp("lsb", "mlkem_hybrid", "recognised"), message=MESSAGE)
    xor_embed(noise, MESSAGE, str(out / "xor_plaintext.png"), xor_lsb)
    add("xor_plaintext", "positive", exp("xor_lsb", "plaintext", "recognised"), message=MESSAGE)
    pub, priv = generate_keypair(128)
    privates["xor_rsa_256bit"] = priv
    width = ((pub[1].bit_length() + 7) // 8) * 2
    from rsa_utils import encrypt_text
    xor_embed(grad, "".join(format(c, f"0{width}x") for c in encrypt_text(MESSAGE, pub)), str(out / "xor_rsa_256bit.png"), xor_lsb)
    add("xor_rsa_256bit", "positive", exp("xor_lsb", "rsa_blocks", "recognised", pub[1].bit_length()),
        public_key=[pub[0], pub[1]], message=MESSAGE)
    xor_embed(grad, blob_hex, str(out / "xor_mlkem.png"), xor_lsb)
    add("xor_mlkem", "positive", exp("xor_lsb", "mlkem_hybrid", "recognised"), message=MESSAGE)

    # ---- images from other tools and damaged images: the analyzer must NOT recognise them
    rng = np.random.default_rng(seed)
    arr = np.array(Image.open(noise))
    flat = arr.reshape(-1)
    flat[:] = (flat & 0xFE) | rng.integers(0, 2, flat.size, dtype=np.uint8)           # another tool filled every LSB
    Image.fromarray(arr).save(out / "other_random_lsb.png"); add("other_random_lsb", "other", exp())
    Image.open(out / "lsb_rsa_256bit.png").save(out / "other_jpeg_of_stego.jpg", quality=95)
    add("other_jpeg_of_stego", "other", exp(), file="other_jpeg_of_stego.jpg")
    pub8, _ = generate_small_keypair()
    embed_r_channel(grad, "HELLO", str(out / "other_rchannel.png"), pub8); add("other_rchannel", "other", exp())
    Image.open(noise).convert("L").save(out / "other_grayscale.png"); add("other_grayscale", "other", exp())
    Image.fromarray(np.dstack([np.array(Image.open(noise)), np.full((SIZE, SIZE), 255, np.uint8)]), "RGBA").save(out / "other_rgba.png")
    add("other_rgba", "other", exp())
    Image.fromarray(np.zeros((3, 3, 3), np.uint8)).save(out / "other_tiny.png")
    add("other_tiny", "other", exp(error="too_small"))
    (out / "broken_not_image.png").write_bytes(b"this is a text file with a .png name\n" * 20)
    add("broken_not_image", "broken", exp(error="not_an_image"))
    data = (out / "lsb_rsa_256bit.png").read_bytes()
    (out / "broken_truncated.png").write_bytes(data[: len(data) // 2]); add("broken_truncated", "broken", exp(error="unreadable"))
    (out / "broken_empty.png").write_bytes(b""); add("broken_empty", "broken", exp(error="empty"))
    # damaged stego: 0.5 % of the payload bits flipped (header intact) / the top bit of the length header flipped
    arr = np.array(Image.open(out / "lsb_rsa_256bit.png")); flat = arr.reshape(-1)
    length = int("".join(str(int(v) & 1) for v in flat[:32]), 2)
    pos = rng.choice(np.arange(32, 32 + 8 * length), size=max(1, 8 * length // 200), replace=False)
    flat[pos] ^= 1
    Image.fromarray(arr).save(out / "damaged_payload.png")
    add("damaged_payload", "damaged", exp("lsb", "unrecognised", "unrecognised", damaged=True))
    arr = np.array(Image.open(out / "lsb_rsa_256bit.png")); arr.reshape(-1)[0] ^= 1
    Image.fromarray(arr).save(out / "damaged_header.png"); add("damaged_header", "damaged", exp())

    (out / "manifest.json").write_text(json.dumps(cases, indent=2), encoding="utf-8")
    if demo_keys:
        (out / "demo_private_keys.json").write_text(json.dumps(
            {"_warning": "THROWAWAY TEST KEYS for the test images only. Never use them for anything else and never commit this file.",
             **{name: {"d": str(d), "n": str(n)} for name, (d, n) in privates.items()}}, indent=2), encoding="utf-8")
    return cases


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="outputs/analyzer_testset")
    ap.add_argument("--image-project", default=str(DEFAULT_IMAGE))
    ap.add_argument("--video-project", default=str(DEFAULT_VIDEO))
    ap.add_argument("--demo-keys", action="store_true", help="also write the throwaway private keys of the RSA test images (for owner mode)")
    args = ap.parse_args()
    cases = generate(args.out, Path(args.image_project), Path(args.video_project), demo_keys=args.demo_keys)
    groups = {}
    for c in cases:
        groups[c["group"]] = groups.get(c["group"], 0) + 1
    print(f"wrote {len(cases)} images and manifest.json to {args.out}: {groups}")
    if args.demo_keys:
        print(f"wrote {args.out}/demo_private_keys.json: throwaway test keys, do not commit")


if __name__ == "__main__":
    main()
