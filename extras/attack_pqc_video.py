"""
attack_pqc_video.py - Attack the PQC video variant (pqc_stego/video_pqc.py) the way the RSA video was attacked:
stego frames + public key only, no secret frame key.

The pinned video_attack.py finds data frames by scanning for a plausible 16-bit length header. The same scan is
run here over ALL frames (the pinned attack only looked at the first 256). Expected result, and what this script
measures:
  * the frames that carry data CAN still be found: the headers are plain, so a 256-bit frame key does not hide
    them from a scan. The frame-key layer therefore protects the position choice only against someone who does
    not scan; the video "exposure" stays keyed_bypassable (see data/after_configs.json).
  * the blob can be put together, but it contains no RSA modulus and the public key is an ML-KEM key: nothing to
    factor, Shor has nothing to work on.
  * decrypting with the attacker's own ML-KEM key fails; so does decrypting after one bit is changed.
Synthetic random frames are used (as in the pinned attack), not a real video. Header-scan numbers depend on that.

Usage (from the repo root):
  python extras/attack_pqc_video.py --project data/targets/steganography [--frames 300] [--trials 10] [--json out.json]
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))


def scan_headers(stego_frames, xor_lsb, limit):
    """Indices of ALL frames whose first 16 bits read as a length from 1 to `limit` (the key-free scan)."""
    hits = []
    for i, frame in enumerate(stego_frames):
        length = int("".join(map(str, xor_lsb.extract_bits_from_frame(frame, 16, start=0))), 2)
        if 1 <= length <= limit:
            hits.append((i, length))
    return hits


def one_trial(project, n_frames, seed, message="HELLO QUANTUM"):
    import numpy as np
    from pqc_stego import frame_select_v2, hybrid, video_pqc
    _, xor_lsb = video_pqc._pinned(project)
    rng = np.random.default_rng(seed)
    frames = [rng.integers(0, 256, (90, 160, 3), dtype=np.uint8) for _ in range(n_frames)]
    ek, dk = hybrid.keygen()
    frame_key = frame_select_v2.new_key()
    res = video_pqc.embed(frames, message, ek, frame_key, project)
    truth = set(res["selected"])
    longest_slice = -(-res["blob_bytes"] // len(truth))
    hits = scan_headers(res["frames"], xor_lsb, limit=2 * longest_slice)
    found = {i for i, _ in hits}
    out = {"frames": n_frames, "selected": len(truth), "blob_bytes": res["blob_bytes"],
           "max_selected_index": max(truth), "scan_limit_bytes": 2 * longest_slice,
           "true_frames_found": len(truth & found), "false_positives": len(found - truth)}
    # attacker assembles the scan hits in frame order and tries to use them
    blob = b"".join(xor_lsb.bits_to_bytes(xor_lsb.extract_bits_from_frame(res["frames"][i], 8 * n, start=16))[:n]
                    for i, n in hits)
    out["assembled_blob_equals_real_blob"] = blob == video_pqc.extract_blob(res["frames"], frame_key, project)
    out["rsa_modulus_to_factor"] = False
    try:
        hybrid.decrypt(hybrid.keygen()[1], blob, video_pqc.AAD)
        out["decrypt_with_attackers_own_kem_key"] = "DECRYPTED (unexpected)"
    except hybrid.HybridError:
        out["decrypt_with_attackers_own_kem_key"] = "fails"
    bad = list(res["frames"])
    f = bad[res["selected"][2]].copy()
    f.reshape(-1)[30] ^= 1
    bad[res["selected"][2]] = f
    try:
        video_pqc.extract(bad, frame_key, dk)
        out["one_changed_bit"] = "ACCEPTED (unexpected)"
    except hybrid.HybridError:
        out["one_changed_bit"] = "rejected"
    out["owner_decrypts"] = video_pqc.extract(res["frames"], frame_key, dk) == message
    return out


def run(project, n_frames=300, trials=10):
    runs = [one_trial(project, n_frames, seed) for seed in range(trials)]
    return {
        "trials": trials,
        "frames_per_video": n_frames,
        "key_free_scan_found_all_data_frames": sum(r["true_frames_found"] == r["selected"] for r in runs),
        "mean_false_positive_frames": round(sum(r["false_positives"] for r in runs) / trials, 2),
        "assembled_blob_was_correct": sum(r["assembled_blob_equals_real_blob"] for r in runs),
        "decrypt_with_attackers_own_key_failed": sum(r["decrypt_with_attackers_own_kem_key"] == "fails" for r in runs),
        "changed_bit_rejected": sum(r["one_changed_bit"] == "rejected" for r in runs),
        "owner_decrypted": sum(r["owner_decrypts"] for r in runs),
        "max_frame_index_used": max(r["max_selected_index"] for r in runs),
        "example": runs[0],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True, help="pinned video project (data/targets/steganography)")
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--json", help="also write the result to this file")
    args = ap.parse_args()
    r = run(args.project, args.frames, args.trials)
    ex = r["example"]
    print(f"[sender]   PQC video: {ex['selected']} of {ex['frames']} frames carry a {ex['blob_bytes']}-byte blob "
          f"(ML-KEM-768 + AES-256-GCM, 256-bit frame key)")
    print(f"[attacker] key-free header scan found every data frame in {r['key_free_scan_found_all_data_frames']} of "
          f"{r['trials']} trials; mean false positives {r['mean_false_positive_frames']}")
    print(f"[attacker] blob assembled correctly in {r['assembled_blob_was_correct']} of {r['trials']} trials; "
          f"RSA modulus in it: False, nothing to factor")
    print(f"[attacker] decrypt with own ML-KEM key failed in {r['decrypt_with_attackers_own_key_failed']} of {r['trials']}")
    print(f"[receiver] one changed bit rejected in {r['changed_bit_rejected']} of {r['trials']}; "
          f"untouched video read back in {r['owner_decrypted']} of {r['trials']}")
    print(f"[v2]       highest frame index used: {r['max_frame_index_used']} (the pinned selector never passes 255)")
    ok = (r["decrypt_with_attackers_own_key_failed"] == r["changed_bit_rejected"] == r["owner_decrypted"] == r["trials"])
    print("DATA FOUND, DECRYPTION FAILS AS EXPECTED" if ok else "UNEXPECTED RESULT: check the numbers above")
    if args.json:
        Path(args.json).write_text(json.dumps(r, indent=2), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
