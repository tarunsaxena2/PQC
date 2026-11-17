"""pipeline.py - the whole analyzer: image in, report out (Week 4, Day 3).

    analyze(source, public_key=None, shor=False, max_bases=3, shots=None, save_evidence=False, assumptions=None) -> report

    python -m stego_analyzer.pipeline --input stego.png [--public-key E,N] [--shor] [--no-keyless] [--json r.json] [--csv r.csv] [--pdf r.pdf]

source: a path, bytes or an uploaded file. public_key: (e, n) or "e,n". --shor runs the project's Shor stage (quantum_stage.py: the real
gate-level circuit on the Aer simulator, about half a minute for N = 21) only when the key is given, N is toy size and the payload is RSA
blocks; evidence records are written only with --save-evidence. Stages: extract -> detect_method -> cipher_identify ->
(toy_attack, the link to quantum_stage) -> report.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from . import cipher_identify, classical_attack, detect_method, extract, owner_mode, report as rpt, toy_attack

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


def _quantum_stage(ident: dict, key, shor: bool, attempts: int, shots, save: bool) -> dict:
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
        return {"status": "not_run", "label": f"N has {n.bit_length()} bits: too large for the simulator, see the estimate"}
    try:
        text = ident["_hex"]
        width = ident["block_hex_width"]
        blocks = [int(text[i:i + width], 16) for i in range(0, len(text), width)]
        res = toy_attack.break_with_shor(n, e, blocks, attempts=attempts, shots=shots, save=save)
    except RuntimeError as err:
        return {"status": "failed", "label": toy_attack.LABEL, "error": str(err)}
    return {"status": "run", "label": toy_attack.LABEL, "factors": [res["p"], res["q"]], "d": res["d"],
            "attempts": res["attempts"], "record_ids": res["record_ids"], "saved": res["saved"], "message": res["text"],
            "note": None if res["text"] is not None else "N was factored, but the blocks are not in the toy character layout"}


def _keyless_stage(ident: dict, key, shor: bool, shots, save: bool, time_budget: float):
    """Read RSA blocks without the public key (keyless.py). None when it does not apply: no RSA blocks, or the key given fits."""
    if ident["kind"] != "rsa_blocks" or ident.get("key_matches") is True:
        return None
    confirm = None
    if shor:
        def confirm(n, e, c):
            return quantum_stage.attack_toy_rsa(n, e, c, shots=shots, save_to=toy_attack.RUNS_PATH if save else None)
    res = keyless.recover_hex(ident["_hex"], shor=confirm, toy_limit=toy_attack.MAX_TOY_N, time_budget=time_budget)
    keep = ("n", "p", "q", "e", "e_known", "layout", "score", "message")
    return {"status": res["status"], "message": res["message"], "label": res["label"], "notes": res["notes"],
            "width_hex": res["width_hex"], "candidates": [{k: c[k] for k in keep} for c in res["candidates"][:5]],
            "quantum_confirmation": res["quantum_confirmation"]}


def analyze(source, public_key=None, shor=False, attempts=toy_attack.MAX_BASES, shots=None, save_evidence=False, assumptions=None,
            keyless=True, keyless_budget=30.0) -> dict:
    keyless_on = keyless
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
    detection = detect_method.detect(flat)
    ident, quantum, found = None, {"status": "not_applicable", "label": "no payload"}, None
    if detection["method"] in ("lsb", "xor_lsb"):
        ident_key = key or ((65537, priv[1]) if priv else None)             # the exact n may come from the private key (e is not used)
        ident = cipher_identify.identify(detection["payload"], ident_key, detection["damaged"])
        if ident["kind"] == "rsa_blocks" and ident["modulus_source"] == "public key" and key is None:
            ident["modulus_source"] = "private key you gave"
        if ident["kind"] == "rsa_blocks":
            ident["_hex"] = detection["payload"].decode("ascii")
        quantum = _quantum_stage(ident, key, shor, attempts, shots, save_evidence)
        if keyless_on:
            found = _keyless_stage(ident, key, shor, shots, save_evidence, keyless_budget)
        ident.pop("_hex", None)
        if priv:
            owner = _owner_stage(ident, detection, priv)
        classic = _classical_stage(ident, key, detection, classical)
        if info.get("lossy"):
            info["note"] = "the image is in a lossy format; hidden data usually does not survive it"
    return rpt.build_report(info, detection, ident, quantum, assumptions=assumptions, owner=owner, classical=classic)


def _print(report: dict) -> None:
    print(f"Stego analyzer: {report['input'].get('name')}")
    for field, value in rpt.summary_rows(report)[1:]:
        if value not in (None, ""):
            print(f"  {field:<24} {value}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analyse a stego image made by the image or video project")
    ap.add_argument("--input", required=True, help="the image to analyse")
    ap.add_argument("--public-key", help="RSA public key as E,N (gives the exact modulus and takes N for Shor)")
    ap.add_argument("--shor", action="store_true", help="run the Shor stage (real circuit, Aer simulator) for a toy N; slow")
    ap.add_argument("--bases", type=int, default=3, help="how many Shor bases the stage may try")
    ap.add_argument("--save-evidence", action="store_true", help="write Shor evidence records to data/quantum_runs.json (agree this with the file's owner)")
    ap.add_argument("--classical", action="store_true", help="also try the ordinary-computer attack on a SMALL key (up to 64 bits, needs --public-key); not the quantum stage")
    ap.add_argument("--private-key", help="owner mode: YOUR OWN RSA private key as D,N, to read your own message back (visible in your shell history)")
    ap.add_argument("--json"), ap.add_argument("--csv"), ap.add_argument("--pdf")
    args = ap.parse_args(argv)
    try:
        report = analyze(args.input, args.public_key, shor=args.shor, max_bases=args.bases, save_evidence=args.save_evidence,
                         private_key=args.private_key, classical=args.classical)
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
