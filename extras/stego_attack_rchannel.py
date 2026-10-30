"""
stego_attack_rchannel.py - Break the R-channel + RSA module (paper Section III.B.1) of the pinned
image project, using only the stego image and the PUBLIC key.

The module keeps the message length in the red value of pixel 0 and one RSA-encrypted character in
the red value of each following pixel. Because a red value is one byte, the modulus must satisfy
n < 256 (and n >= 128 so ASCII fits): the key is at most 8 bits. Two attacks are shown:
  1. factor n, rebuild d, decrypt (same idea as the other attack scripts);
  2. no factoring at all: encrypt every possible character with the public key and look the
     ciphertext up (the cipher is a fixed substitution on at most 256 values).
--survey also draws many keys with the module's own generate_small_keypair() and breaks every one
of them, to record the real key size the module can produce.

Usage (from the repo root):
  python extras/stego_attack_rchannel.py --project data/targets/final-year-part1 --demo
  python extras/stego_attack_rchannel.py --project data/targets/final-year-part1 --survey 500
"""
import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stego_attack_image import factor_n  # noqa: E402


def read_red_channel(stego_path):
    """What an attacker sees: the length in pixel 0 and the red values after it. No key needed."""
    import numpy as np
    from PIL import Image
    flat = np.array(Image.open(stego_path).convert("RGB")).reshape(-1, 3)
    length = int(flat[0, 0])
    return [int(v) for v in flat[1:length + 1, 0]]


def break_by_factoring(pub, cipher_vals):
    """Factor n, rebuild d, decrypt."""
    e, n = pub
    p, q = factor_n(n)
    d = pow(e, -1, (p - 1) * (q - 1))
    return "".join(chr(pow(c, d, n)) for c in cipher_vals), (p, q, d)


def break_by_lookup(pub, cipher_vals):
    """Build the table character -> ciphertext with the public key, then read the message back."""
    e, n = pub
    table = {pow(m, e, n): chr(m) for m in range(n)}
    return "".join(table[c] for c in cipher_vals)


def survey(generate_small_keypair, draws, secret="HELLO QUANTUM"):
    """Draw keys with the project's own generator and break each one. Returns a summary dict."""
    sizes, broken, moduli = set(), 0, set()
    for _ in range(draws):
        pub, priv = generate_small_keypair()
        e, n = pub
        cipher = [pow(ord(ch), e, n) for ch in secret]
        by_factoring, _ = break_by_factoring(pub, cipher)
        by_lookup = break_by_lookup(pub, cipher)
        if by_factoring == secret and by_lookup == secret:
            broken += 1
        sizes.add(n.bit_length())
        moduli.add(n)
    return {"draws": draws, "broken": broken, "modulus_bit_lengths": sorted(sizes),
            "smallest_n": min(moduli), "largest_n": max(moduli), "distinct_n": len(moduli)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True, help="path to the pinned image project")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--survey", type=int, default=0, help="draw this many keys and break each one")
    ap.add_argument("--out", default="outputs", help="folder for the demo images")
    args = ap.parse_args()

    sys.path.insert(0, args.project)
    from r_channel_stego import generate_small_keypair, embed_r_channel
    from PIL import Image

    if args.demo or not args.survey:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        cover, stego = str(out / "rch_cover.png"), str(out / "rch_stego.png")
        Image.frombytes("RGB", (64, 64), os.urandom(64 * 64 * 3)).save(cover)
        pub, priv = generate_small_keypair()
        secret = "HELLO QUANTUM"
        embed_r_channel(cover, secret, stego, pub)
        print(f"[sender]   public key e={pub[0]} n={pub[1]} ({pub[1].bit_length()}-bit modulus, n < 256)")
        cipher = read_red_channel(stego)
        print(f"[attacker] read {len(cipher)} red values without any key")
        text, (p, q, d) = break_by_factoring(pub, cipher)
        print(f"[attacker] 1. factored n = {p} x {q}, d = {d}, decrypted: {text}")
        text2 = break_by_lookup(pub, cipher)
        print(f"[attacker] 2. lookup table of {pub[1]} entries, no factoring, decrypted: {text2}")
        print("BREAK SUCCESSFUL" if text == secret and text2 == secret else "BREAK FAILED")
    if args.survey:
        result = survey(generate_small_keypair, args.survey)
        print(f"[survey]   {result['broken']} of {result['draws']} keys broken; modulus bit lengths "
              f"{result['modulus_bit_lengths']}; n from {result['smallest_n']} to {result['largest_n']} "
              f"({result['distinct_n']} distinct n seen)")


if __name__ == "__main__":
    main()
