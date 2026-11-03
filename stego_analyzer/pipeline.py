"""pipeline.py - the whole analyzer: image in, report out (Week 4, Day 3).

    analyze(source, public_key=None, shor=False, attempts=8, shots=1024, save_evidence=False, assumptions=None) -> report

    python -m stego_analyzer.pipeline --input stego.png [--public-key E,N] [--shor] [--json r.json] [--csv r.csv] [--pdf r.pdf]

source: a path, bytes or an uploaded file. public_key: (e, n) or "e,n". --shor runs the real Shor circuit (Aer simulator) only
when the key is given, N is toy size (see toy_attack.py) and the payload is RSA blocks; evidence records are written only with
--save-evidence. Stages: extract -> detect_method -> cipher_identify -> (toy_attack) -> report.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from . import cipher_identify, detect_method, extract, report as rpt, toy_attack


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


def _quantum_stage(ident: dict, key, shor: bool, attempts: int, shots: int, save: bool) -> dict:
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
        shor_res = toy_attack.factor_with_shor(n, attempts=attempts, shots=shots, save=save)
    except RuntimeError as err:
        return {"status": "failed", "label": toy_attack.LABEL, "error": str(err)}
    dec = toy_attack.decrypt_toy_blocks(blocks, e, n, shor_res["p"], shor_res["q"])
    return {"status": "run", "label": toy_attack.LABEL, "factors": [shor_res["p"], shor_res["q"]], "d": dec["d"],
            "attempts": shor_res["attempts"], "record_ids": shor_res["record_ids"], "saved": shor_res["saved"],
            "message": dec["text"],
            "note": None if dec["text"] is not None else "N was factored, but the blocks are not in the toy character layout"}


def analyze(source, public_key=None, shor=False, attempts=8, shots=1024, save_evidence=False, assumptions=None) -> dict:
    key = parse_public_key(public_key)
    name = os.path.basename(os.fspath(source)) if isinstance(source, (str, os.PathLike)) else getattr(source, "name", "<upload>")
    try:
        flat, info = extract.load_rgb(source)
    except extract.AnalyzerInputError as err:
        return rpt.build_report({"name": name}, None, None, {}, error={"reason": err.reason, "message": str(err)},
                                assumptions=assumptions)
    info["name"] = name
    detection = detect_method.detect(flat)
    ident, quantum = None, {"status": "not_applicable", "label": "no payload"}
    if detection["method"] in ("lsb", "xor_lsb"):
        ident = cipher_identify.identify(detection["payload"], key, detection["damaged"])
        if ident["kind"] == "rsa_blocks":
            ident["_hex"] = detection["payload"].decode("ascii")
        quantum = _quantum_stage(ident, key, shor, attempts, shots, save_evidence)
        ident.pop("_hex", None)
        if info.get("lossy"):
            info["note"] = "the image is in a lossy format; hidden data usually does not survive it"
    return rpt.build_report(info, detection, ident, quantum, assumptions=assumptions)


def _print(report: dict) -> None:
    print(f"Stego analyzer: {report['input'].get('name')}")
    for field, value in rpt.summary_rows(report)[1:]:
        if value not in (None, ""):
            print(f"  {field:<24} {value}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analyse a stego image made by the image or video project")
    ap.add_argument("--input", required=True, help="the image to analyse")
    ap.add_argument("--public-key", help="RSA public key as E,N (gives the exact modulus and takes N for Shor)")
    ap.add_argument("--shor", action="store_true", help="run the real Shor circuit (Aer simulator) for a toy N")
    ap.add_argument("--attempts", type=int, default=8)
    ap.add_argument("--save-evidence", action="store_true", help="write Shor evidence records (agree this with the file's owner)")
    ap.add_argument("--json"), ap.add_argument("--csv"), ap.add_argument("--pdf")
    args = ap.parse_args(argv)
    try:
        report = analyze(args.input, args.public_key, shor=args.shor, attempts=args.attempts, save_evidence=args.save_evidence)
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
