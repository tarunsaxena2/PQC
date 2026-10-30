"""
attack_pqc_image.py - Attack the PQC image variant (pqc_stego/image_pqc.py) the same way the RSA
image was attacked: stego image + public key only, no secret.

What the attacker CAN do: read the hidden blob (the pinned embedding is keyless, so extraction works).
What the attacker CANNOT do here: there is no RSA modulus in the blob and the public key is an
ML-KEM key, so there is nothing to factor and Shor's algorithm has nothing to work on. Decrypting
with any key other than the receiver's fails, and so does decrypting a changed image.

Also measured, for the open risk "a larger PQC payload may be easier to detect": how many colour
values change in the cover for the RSA payload and for the PQC payload of the same message.
This counts changes only; no steganalysis test (chi-square, RS) was run.

Usage (from the repo root):
  python extras/attack_pqc_image.py --project data/targets/final-year-part1
"""
import argparse
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))


def changed_values(cover_path, stego_path):
    """(changed colour values, total colour values) between two images of the same size."""
    import numpy as np
    from PIL import Image
    a = np.array(Image.open(cover_path).convert("RGB")).reshape(-1)
    b = np.array(Image.open(stego_path).convert("RGB")).reshape(-1)
    return int((a != b).sum()), int(a.size)


def run(project, out_dir, message="HELLO QUANTUM", size=(200, 200)):
    """Run the whole attack. Returns a dict of results (also used by the tests)."""
    from PIL import Image
    from pqc_stego import hybrid, image_pqc

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cover, stego = out / "pqc_cover.png", out / "pqc_stego.png"
    Image.frombytes("RGB", size, os.urandom(size[0] * size[1] * 3)).save(cover)
    result = {"message": message}

    # Sender
    ek, dk = hybrid.keygen()
    result["hidden_text_bytes"] = image_pqc.embed(cover, message, stego, ek, project)

    # Attacker, step 1: extraction works without any key
    blob = image_pqc.extract_blob(stego, project)
    result["extraction_works"] = True
    result["blob_bytes"] = len(blob)
    result["kem_ciphertext_bytes"] = hybrid.KEM_CT_BYTES
    result["rsa_modulus_in_blob"] = False

    # Attacker, step 2: there is nothing to factor. The only public number is an ML-KEM key.
    result["public_key_bytes"] = len(ek)
    result["public_key_is_rsa_modulus"] = False

    # Attacker, step 3: decrypt with a key the attacker can make (their own) -> fails
    _, attacker_dk = hybrid.keygen()
    try:
        hybrid.decrypt(attacker_dk, blob)
        result["wrong_key_decrypts"] = True
    except hybrid.HybridError:
        result["wrong_key_decrypts"] = False

    # Tamper test: change one colour value inside the blob, receiver must refuse
    import numpy as np
    arr = np.array(Image.open(stego).convert("RGB"))
    flat = arr.reshape(-1).copy()
    flat[8 * 1090 + 100] ^= 1
    tampered = out / "pqc_tampered.png"
    Image.fromarray(flat.reshape(arr.shape), "RGB").save(tampered)
    try:
        image_pqc.extract(tampered, dk, project)
        result["tampered_decrypts"] = True
    except ValueError:                           # HybridError is a ValueError
        result["tampered_decrypts"] = False

    # Receiver still reads the untouched image
    result["receiver_reads_message"] = image_pqc.extract(stego, dk, project) == message

    # Detectability: colour values changed, RSA payload vs PQC payload (same message, same cover)
    sys.path.insert(0, str(project))
    from rsa_lsb_stego import rsa_lsb_embed
    from rsa_utils import generate_keypair
    rsa_stego = out / "rsa_stego.png"
    pub, _ = generate_keypair(bits=16)
    rsa_lsb_embed(str(cover), message, str(rsa_stego), pub)
    rsa_changed, total = changed_values(cover, rsa_stego)
    pqc_changed, _ = changed_values(cover, stego)
    result["colour_values_total"] = total
    result["rsa_toy_changed"] = rsa_changed
    result["pqc_changed"] = pqc_changed
    result["pqc_changed_percent"] = round(100.0 * pqc_changed / total, 2)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True, help="path to the pinned image project")
    ap.add_argument("--out", default=None, help="folder for the demo images (default: a temp folder)")
    args = ap.parse_args()
    out = args.out or tempfile.mkdtemp(prefix="pqc_attack_")
    r = run(args.project, out)
    print(f"[sender]   hid {r['message']!r} as {r['hidden_text_bytes']} text bytes (ML-KEM-768 + AES-256-GCM)")
    print(f"[attacker] extraction works without a key: blob of {r['blob_bytes']} bytes "
          f"(KEM ciphertext {r['kem_ciphertext_bytes']} bytes first)")
    print(f"[attacker] RSA modulus in the blob: {r['rsa_modulus_in_blob']}; the {r['public_key_bytes']}-byte public key "
          f"is an ML-KEM key, not a product of two primes: nothing to factor")
    print(f"[attacker] decrypt with the attacker's own ML-KEM key succeeds: {r['wrong_key_decrypts']}")
    print(f"[receiver] tampered image decrypts: {r['tampered_decrypts']}; untouched image reads back: "
          f"{r['receiver_reads_message']}")
    print(f"[measure]  colour values changed in a {r['colour_values_total']}-value cover: RSA toy payload "
          f"{r['rsa_toy_changed']}, PQC payload {r['pqc_changed']} ({r['pqc_changed_percent']} %)")
    ok = (r["extraction_works"] and not r["wrong_key_decrypts"] and not r["tampered_decrypts"]
          and r["receiver_reads_message"])
    print("ATTACK FAILED AS EXPECTED (extraction works, nothing to factor, decryption fails)" if ok
          else "UNEXPECTED RESULT: check the output above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
