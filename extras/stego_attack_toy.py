"""
stego_attack_toy.py - Toy-RSA version of the stego break (N = 15 or 21),
sized so Shor's algorithm can factor N on a simulator.

Each ASCII char is split into two base-N digits (each < N), each digit is
RSA-encrypted, and the results are hidden with the project's LSB routine.

--shor replaces the classical factor_n() with the Q1 Shor circuit (src/q1_shor.py, Aer simulator,
toy size). The factors then come only from measured counts; nothing is factored classically. Each
Shor attempt is saved as an evidence record in data/quantum_runs.json unless --no-save is given.
Shor succeeds in about half of the runs for these N, so up to --attempts runs are made.

Usage (from the repo root; also works from inside extras/):
  python extras/stego_attack_toy.py --project data/targets/final-year-part1 --n 15
  python extras/stego_attack_toy.py --project data/targets/final-year-part1 --n 21 --shor
"""
import argparse
import os
import sys
from math import gcd
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))                 # stego_attack_image lives next to this file
sys.path.insert(0, str(HERE.parent))          # src.q1_shor lives in the repo root

from stego_attack_image import factor_n, hex_width  # noqa: E402  classical path (default)

TOY_PRIMES = {15: (3, 5), 21: (3, 7)}


def make_toy_keys(n):
    """Return (public, private) toy RSA keys for N = 15 or 21."""
    p, q = TOY_PRIMES[n]
    phi = (p - 1) * (q - 1)
    e = next(x for x in range(3, phi) if gcd(x, phi) == 1)
    d = pow(e, -1, phi)
    return (e, n), (d, n)


def encode(text, n):
    """char -> two base-n digits, all < n."""
    digits = []
    for ch in text:
        c = ord(ch)
        assert c < 128, "ASCII only"
        digits += [c // n, c % n]
    return digits


def decode(digits, n):
    """Rebuild text from base-N digit pairs."""
    return "".join(chr(digits[i] * n + digits[i + 1])
                   for i in range(0, len(digits), 2))


def shor_factor_n(n, attempts=8, save=True, shots=1024):
    """Factor toy N with the Q1 Shor circuit only. Returns (p, q, attempts_used, record_ids).

    Raises RuntimeError if no attempt gives factors. Never calls a classical factoring routine.
    """
    from src.q1_shor import run_q1, save_run
    ids = []
    for attempt in range(1, attempts + 1):
        record, diagram = run_q1(n, shots=shots)
        if save:
            save_run(record, diagram)
        ids.append(record["id"])
        found = record["result"]["factors_found"]
        if found:
            best = max(found, key=lambda item: item["shots"])["factors"]
            p, q = sorted(best)
            if p * q != n:                       # the circuit result is checked, not trusted
                raise RuntimeError(f"Shor result {p} x {q} does not multiply to {n}")
            return p, q, attempt, ids
    raise RuntimeError(f"Shor found no factors of {n} in {attempts} attempts")


def main():
    """Run the toy-RSA stego attack for N = 15 or 21."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--n", type=int, default=21, choices=[15, 21])
    ap.add_argument("--shor", action="store_true", help="factor N with the Q1 Shor circuit (Aer simulator)")
    ap.add_argument("--attempts", type=int, default=8, help="max Shor attempts with --shor")
    ap.add_argument("--no-save", action="store_true", help="with --shor: do not write evidence records")
    ap.add_argument("--out", default="outputs", help="folder for the demo images")
    args = ap.parse_args()

    sys.path.insert(0, args.project)
    from lsb_stego import embed_lsb, extract_lsb
    from PIL import Image

    n = args.n
    out = Path(args.out)
    out.mkdir(exist_ok=True)
    cover, stego = str(out / "toy_cover.png"), str(out / "toy_stego.png")
    Image.frombytes("RGB", (200, 200), os.urandom(200 * 200 * 3)).save(cover)

    # Sender
    pub, priv = make_toy_keys(n)
    secret = "HELLO"
    w = hex_width(n)
    cipher = [pow(m, pub[0], n) for m in encode(secret, n)]
    embed_lsb(cover, "".join(format(c, f"0{w}x") for c in cipher), stego)
    print(f"[sender]   toy key e={pub[0]} N={n}; hid '{secret}' in {stego}")

    # Attacker: only the stego image and the public key
    hex_str = extract_lsb(stego)
    blocks = [int(hex_str[i:i + w], 16) for i in range(0, len(hex_str), w)]
    print(f"[attacker] extracted {len(blocks)} ciphertext blocks")
    if args.shor:
        p, q, used, ids = shor_factor_n(n, args.attempts, save=not args.no_save)
        how = f"Shor circuit (Aer simulator, toy size), attempt {used}, records {ids}"
    else:
        p, q = factor_n(n)
        how = "classical factoring"
    d = pow(pub[0], -1, (p - 1) * (q - 1))
    text = decode([pow(c, d, n) for c in blocks], n)
    print(f"[attacker] factored N = {p} x {q} by {how}, recovered d = {d}")
    print(f"[attacker] DECRYPTED MESSAGE: {text}")
    print("BREAK SUCCESSFUL" if text == secret else "BREAK FAILED")


if __name__ == "__main__":
    main()