"""pipeline.py - the whole analyzer: image in, report out (Week 4).

    analyze(source, public_key=None, private_key=None, shor=False, max_bases=3, shots=None, save_evidence=False,
            classical=False, assumptions=None, keyless=True, keyless_budget=30.0) -> report

    python -m stego_analyzer.pipeline --input stego.png [--public-key E,N] [--private-key D,N] [--shor] [--classical]
        [--no-keyless] [--bases N] [--save-evidence] [--json r.json] [--csv r.csv] [--pdf r.pdf]

source: a path, bytes or an uploaded file.
public_key: (e, n) or "e,n" - gives the exact modulus and lets Shor and the classical attack take N from it.
private_key: YOUR OWN (d, n) or "d,n" - owner mode (not an attack): reads your own message back exactly; never stored.
--shor runs the project's ONE Shor route (quantum_stage.py: the real gate-level circuit on the Aer simulator, about half a
minute for N = 21) only when the key is given, N is toy size and the payload is RSA blocks; evidence records are written
only with --save-evidence.
--classical runs an ordinary-computer attack (classical_attack.py, Pollard's rho) on a SMALL key (up to 64 bits); it never
touches a toy key (those are the Shor stage's) or a large one.
Without a usable public key, RSA blocks are also given to keyless.py: a classical search for readable text over tiny
moduli (labelled, not quantum); a toy modulus it finds is confirmed by the Shor stage when --shor is also given.
Stages: extract -> detect_method -> cipher_identify -> (toy_attack | keyless | owner_mode | classical_attack) -> report.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from . import cipher_identify, classical_attack, detect_method, extract, keyless, owner_mode, quantum_stage
from . import report as rpt
from . import toy_attack

EVIDENCE_PATH = Path(__file__).resolve().parents[1] / "data" / "quantum_runs.json"


def parse_public_key(value):
    """(e, n) from '65537,3233', '65537 3233', '{"e":..,"n":..}' or a tuple. None if empty."""
    if value in (None, "", ()):
        return None
    if isinstance(value, (tuple, list)) and len(value) == 2:
        e, n = int(value[0]), int(value[1])
    else:
        text = str(value).strip()
        if text.startswith("{"):
            data = json.loads(text)
            e, n = int(data["e"]), int(data["n"])
        else:
            parts = re.split(r"[,\s;:]+", text)
            if len(parts) != 2:
                raise ValueError("public key must be two numbers: e,n")
            e, n = int(parts[0]), int(parts[1])
    if e < 3 or n < 4:
        raise ValueError("public key values are too small to be an RSA key")
    return e, n


def _quantum_stage(ident: dict, detection: dict, key, shor: bool, max_bases: int, shots, save_to) -> dict:
    if ident["kind"] != "rsa_blocks":
        return {"status": "not_applicable", "label": "no RSA payload"}
    if not shor:
        return {"status": "not_requested", "label": "the Shor stage was not requested"}
    if key is None:
        return {"status": "not_applicable", "label": "the public key is needed to take N from"}
    e, n = key
    if not ident["key_matches"]:
        return {"status": "not_applicable", "label": "the public key does not fit the payload"}
    if not toy_attack.is_toy(n):
        label = f"N has {n.bit_length()} bits: too large for the simulator, see the estimate"
        if n.bit_length() <= classical_attack.MAX_BITS:
            label += ("; this size is small enough for an ordinary computer (try --classical, "
                      "or the classical attack box on the page)")
        return {"status": "not_run", "label": label}
    text = detection["payload"].decode("ascii")
    width = ident["block_hex_width"]
    blocks = [int(text[i:i + width], 16) for i in range(0, len(text), width)]
    return toy_attack.run(n, e, blocks, save_to=save_to, max_bases=max_bases, shots=shots)


def _keyless_stage(ident: dict, detection: dict, shor: bool, shots, save_to, time_budget: float):
    """Read RSA blocks without the public key (keyless.py). None when it does not apply: no RSA blocks, or a key that fits."""
    if ident["kind"] != "rsa_blocks" or ident.get("key_matches") is True:
        return None
    confirm = None
    if shor:
        def confirm(n, e, c):
            return quantum_stage.attack_toy_rsa(n, e, c, shots=shots, save_to=save_to)
    text = detection["payload"].decode("ascii")
    res = keyless.recover_hex(text, shor=confirm, toy_limit=quantum_stage.MAX_TOY_N, time_budget=time_budget)
    keep = ("n", "p", "q", "e", "e_known", "layout", "score", "message")
    return {"status": res["status"], "message": res["message"], "label": res["label"], "notes": res["notes"],
            "width_hex": res["width_hex"], "candidates": [{k: c[k] for k in keep} for c in res["candidates"][:5]],
            "quantum_confirmation": res["quantum_confirmation"]}


def _owner_stage(ident: dict, detection: dict, priv) -> dict:
    """Read YOUR OWN message with YOUR OWN private key (owner_mode.py). Not an attack."""
    if ident["kind"] == "rsa_blocks":
        return owner_mode.decrypt_rsa_blocks(detection["payload"].decode("ascii"), priv)
    if ident["kind"] == "mlkem_hybrid":
        return {"status": "not_applicable", "label": owner_mode.LABEL, "message": None,
                "note": "this is an ML-KEM hybrid blob; it needs the receiver's decapsulation key, not an RSA private key"}
    if ident["kind"] == "plaintext":
        return {"status": "not_applicable", "label": owner_mode.LABEL, "message": None, "note": "the payload is not encrypted"}
    return {"status": "not_applicable", "label": owner_mode.LABEL, "message": None, "note": "the payload is not RSA ciphertext"}


def _classical_stage(ident: dict, key, detection: dict, classical: bool) -> dict:
    """An ordinary-computer attack on a SMALL key (classical_attack.py). Not the quantum stage."""
    base = {"status": "not_applicable", "label": classical_attack.LABEL, "bits": None, "factors": None, "message": None,
            "seconds": None, "note": ""}
    if ident["kind"] != "rsa_blocks":
        return {**base, "note": "no RSA payload"}
    if key is None:
        return {**base, "note": "the public key is needed for the classical attack"}
    e, n = key
    if not classical:
        return {**base, "status": "not_requested", "bits": n.bit_length()}
    return classical_attack.attack(n, e, detection["payload"].decode("ascii"))


def analyze(source, public_key=None, private_key=None, shor=False, max_bases=3, shots=None, save_evidence=False,
            classical=False, assumptions=None, keyless=True, keyless_budget=30.0) -> dict:
    """Analyse one image. Raises ValueError for a public and private key that disagree on n."""
    key = parse_public_key(public_key)
    priv = owner_mode.parse_private_key(private_key)
    if key and priv and key[1] != priv[1]:
        raise ValueError("the public key and the private key have different n")
    name = os.path.basename(os.fspath(source)) if isinstance(source, (str, os.PathLike)) else getattr(source, "name", "<upload>")
    try:
        flat, info = extract.load_rgb(source)
    except extract.AnalyzerInputError as err:
        return rpt.build_report({"name": name}, None, None, {}, error={"reason": err.reason, "message": str(err)},
                                assumptions=assumptions)
    info["name"] = name
    if info.get("lossy"):
        info["note"] = "the image is in a lossy format; hidden data usually does not survive it"
    detection = detect_method.detect(flat)
    ident, quantum, found, owner, classic = None, {"status": "not_applicable", "label": "no payload"}, None, None, None
    if detection["method"] in ("lsb", "xor_lsb"):
        ident_key = key or ((65537, priv[1]) if priv else None)
        ident = cipher_identify.identify(detection["payload"], ident_key, detection["damaged"])
        if ident["kind"] == "rsa_blocks" and ident["modulus_source"] == "public key" and key is None:
            ident["modulus_source"] = "private key you gave"
        save_to = EVIDENCE_PATH if save_evidence else None
        quantum = _quantum_stage(ident, detection, key, shor, max_bases, shots, save_to)
        if keyless:
            found = _keyless_stage(ident, detection, shor, shots, save_to, keyless_budget)
        if priv:
            owner = _owner_stage(ident, detection, priv)
        classic = _classical_stage(ident, key, detection, classical)
    return rpt.build_report(info, detection, ident, quantum, assumptions=assumptions, owner=owner, classical=classic,
                            keyless=found)


def _print(report: dict) -> None:
    print(f"Stego analyzer: {report['input'].get('name')}")
    for field, value in rpt.summary_rows(report)[1:]:
        if value not in (None, ""):
            print(f"  {field:<24} {value}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analyse a stego image made by the image or video project")
    ap.add_argument("--input", required=True, help="the image to analyse")
    ap.add_argument("--public-key", help="RSA public key as E,N (gives the exact modulus and takes N for Shor)")
    ap.add_argument("--private-key", help="owner mode: YOUR OWN RSA private key as D,N, to read your own message back "
                    "(visible in your shell history)")
    ap.add_argument("--shor", action="store_true", help="run the project's Shor stage (real circuit, Aer simulator) for a toy N; slow")
    ap.add_argument("--bases", type=int, default=3, help="how many Shor bases the stage may try")
    ap.add_argument("--save-evidence", action="store_true", help="write Shor evidence records to data/quantum_runs.json "
                    "(agree this with the file's owner)")
    ap.add_argument("--classical", action="store_true", help="also try the ordinary-computer attack on a SMALL key "
                    "(up to 64 bits, needs --public-key); not the quantum stage")
    ap.add_argument("--no-keyless", action="store_true", help="do not try to read the message without the public key")
    ap.add_argument("--json"), ap.add_argument("--csv"), ap.add_argument("--pdf")
    args = ap.parse_args(argv)
    try:
        report = analyze(args.input, args.public_key, private_key=args.private_key, shor=args.shor, max_bases=args.bases,
                         save_evidence=args.save_evidence, classical=args.classical, keyless=not args.no_keyless)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    _print(report)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
    if args.csv:
        with open(args.csv, "wb") as fh:
            fh.write(rpt.to_csv_bytes(report))
    if args.pdf:
        with open(args.pdf, "wb") as fh:
            fh.write(rpt.to_pdf_bytes(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
