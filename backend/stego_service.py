"""
stego_service.py - the audio steganography engine (audio_stego/, from the PQC-Final project) behind the web API.

What it does: hide a message in a WAV with ML-KEM keys, take it out again, and measure both. The engine is the teacher's own
code and is not changed: `audio_stego/code` (hide/extract) and `audio_stego/dashboard/{pipeline,metrics,compare,extras,pdf_report}.py`
(the measurements). This file only does what the Streamlit app did around them: keep a run's files, put the results in a form a
browser can use, and clean up.

Files and secrets
-----------------
Every action works in its own folder  <base>/u<user id>/<kind>_<id>/  and nothing else is kept:
  hide_<id>  carrier.wav (the cover), stego.wav, receiver.ek, receiver.dk.enc, qkd_sim.key, message.txt, record.json, signature files
  dec_<id>   stego.wav, decrypted.bin, report.pdf          (the secret key file and the passphrase are used and deleted at once)
  cmp_<id>   cover.wav, stego.wav, recovered.wav, secret.wav, parameters.csv, report.pdf
A folder is deleted after PQC_STEGO_TTL_MIN minutes (30) or when the person has more than PQC_STEGO_MAX_RUNS (8). The passphrase is never
written anywhere. The server does keep the cover audio and the message of a hide for that time, so the receiver's page can measure
quality and bit errors against them (the teacher's app kept them in memory for the same reason).
"""
import hashlib
import io
import json
import os
import platform
import re
import shutil
import sys
import time
import uuid
from types import SimpleNamespace

import numpy as np

from . import stego_compare, uploads

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audio_stego")
MAX_MB = int(os.environ.get("PQC_STEGO_MAX_MB", "10"))
TTL_SECONDS = int(os.environ.get("PQC_STEGO_TTL_MIN", "30")) * 60
MAX_RUNS = int(os.environ.get("PQC_STEGO_MAX_RUNS", "8"))
MIN_PASSPHRASE = 8
CHANNEL_ERROR = 0.02                    # BB84 simulation
MAX_TEXT_CHARS = 100_000
LEVELS = (512, 768, 1024)
MODES = ("pqc", "hybrid-x25519", "hybrid-qkdsim")
_ID = re.compile(r"^[0-9a-f]{16}$")
_KINDS = ("hide", "dec", "cmp")
DOWNLOADS = {   # name -> label. Only these can be downloaded, by exact name.
    "stego.wav": "Stego WAV", "receiver.dk.enc": "Secret key (.dk.enc)", "receiver.ek": "Public key (.ek)",
    "qkd_sim.key": "Simulated-QKD key", "stego.sig": "Signature (.sig)", "sender.vk": "Sender verification key (.vk)",
    "decrypted.bin": "Decrypted file", "report.pdf": "Report (PDF)", "parameters.csv": "Parameters (CSV)",
    "cover.wav": "Original cover", "recovered.wav": "Recovered hidden audio", "secret.wav": "Original secret audio",
}


class StegoError(Exception):
    """A problem the person can fix. `status` is the HTTP code the router answers with."""

    def __init__(self, message, status=400, trace=None):
        super().__init__(message)
        self.status = status
        self.trace = trace


# ------------------------------------------------------------------ the engine, loaded on first use
_E = None


def engine():
    global _E
    if _E is None:
        for sub in ("code", "dashboard", "scripts"):
            path = os.path.join(ROOT, sub)
            if path not in sys.path:
                sys.path.insert(0, path)
        import compare as C
        import extras as X
        import facade_cv2 as F2
        import metrics as M
        import pdf_report as PDF
        import pipeline as P
        from key_layer.sender_auth import available as sig_available, signature_size
        _E = SimpleNamespace(P=P, M=M, C=C, X=X, PDF=PDF, F=P.F, F2=F2, sig_available=sig_available, signature_size=signature_size)
    return _E


# ------------------------------------------------------------------ small helpers
def jsonable(v):
    """numpy, bytes and paths to plain JSON; NaN becomes None and infinity the word "infinite"."""
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, np.ndarray):
        return jsonable(v.tolist())
    if isinstance(v, (np.bool_, bool)):
        return bool(v)
    if isinstance(v, (np.integer, int)):
        return int(v)
    if isinstance(v, (np.floating, float)):
        f = float(v)
        return None if f != f else ("infinite" if f > 0 else "-infinite") if f in (float("inf"), float("-inf")) else f
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, os.PathLike):
        return str(v)
    return v


def _is_wav(data):
    return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE"


def check_wav_upload(data, label):
    if len(data) > MAX_MB * 1024 * 1024:
        raise StegoError("%s is larger than %d MB." % (label, MAX_MB), 413)
    if not _is_wav(data):
        raise StegoError("%s is not a WAV file." % label)


def check_passphrase(passphrase, minimum=1):
    if not passphrase or len(passphrase) < minimum:
        raise StegoError("The passphrase must have at least %d characters." % minimum if minimum > 1 else "Type the passphrase.")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ where the files live, and cleaning up
def base_dir():
    return os.environ.get("PQC_STEGO_DIR") or os.path.join(uploads.UPLOAD_ROOT, "_stego")


def user_dir(user_id):
    return os.path.join(base_dir(), "u%d" % user_id)


def purge(user_id, now=None):
    """Delete this person's expired folders, and the oldest ones so that one more fits within MAX_RUNS (it runs before a new folder is made)."""
    d = user_dir(user_id)
    if not os.path.isdir(d):
        return
    now = now or time.time()
    items = sorted(((os.path.getmtime(os.path.join(d, n)), n) for n in os.listdir(d)), reverse=True)
    for i, (mtime, name) in enumerate(items):
        if now - mtime > TTL_SECONDS or i >= MAX_RUNS - 1:
            shutil.rmtree(os.path.join(d, name), ignore_errors=True)


def new_dir(user_id, kind):
    purge(user_id)
    run_id = uuid.uuid4().hex[:16]
    path = os.path.join(user_dir(user_id), "%s_%s" % (kind, run_id))
    os.makedirs(path, mode=0o700)
    return run_id, path


def find_dir(user_id, kind, run_id):
    """The folder of one of this person's runs, or None. The id is checked, so it cannot point anywhere else."""
    if kind not in _KINDS or not _ID.match(run_id or ""):
        return None
    path = os.path.join(user_dir(user_id), "%s_%s" % (kind, run_id))
    return path if os.path.isdir(path) and time.time() - os.path.getmtime(path) <= TTL_SECONDS else None


def delete_run(user_id, kind, run_id):
    path = find_dir(user_id, kind, run_id)
    if path:
        shutil.rmtree(path, ignore_errors=True)
    return bool(path)


def file_path(user_id, kind, run_id, name):
    if name not in DOWNLOADS:
        return None
    base = find_dir(user_id, kind, run_id)
    path = os.path.join(base, name) if base else None
    return path if path and os.path.isfile(path) else None


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)


def _file_list(user_id, kind, run_id, names):
    out = []
    base = find_dir(user_id, kind, run_id)
    for n in names:
        p = os.path.join(base, n)
        if os.path.isfile(p):
            out.append({"name": n, "label": DOWNLOADS[n], "bytes": os.path.getsize(p),
                        "url": "/stego/runs/%s/%s/files/%s" % (kind, run_id, n)})
    return out


# ------------------------------------------------------------------ overview and carriers
FEATURES = [
    ("Key layer", "ML-KEM-512/768/1024 key pairs (liboqs; OpenSSL and pure-Python fallbacks are labelled 'not the liboqs result')", "audio_stego/code/key_layer/", "Hide"),
    ("Key layer", "Hybrid X25519 + ML-KEM-768 and simulated-QKD hybrid (BB84 simulation, NOT quantum security)", "key_layer/modes.py, bb84_sim.py", "Hide (mode), Decrypt (QBER)"),
    ("Key layer", "Secret key stored encrypted with a passphrase (.dk.enc, scrypt); wrong passphrase is refused", "key_layer/dk_storage.py", "Decrypt"),
    ("Key layer", "HKDF key derivation: AES key and the key that places data in the audio (fingerprints only, never the secrets)", "key_layer/keys_v2.py", "Hide (sender keys), Decrypt (keys)"),
    ("Container", "Container with magic + header, AES-128-CBC + HMAC or AES-GCM", "container_crypto.py, container_header.py", "Hide, Decrypt"),
    ("Audio layer", "DCT + QIM embedding in 16-bit mono WAV, keyed placement, capacity check", "audio_layer/audio_core.py", "Hide"),
    ("Measurements", "SNR, PSNR, SSIM, MSE, correlation, changed samples, BER, avalanche test, imperceptibility checks", "dashboard/metrics.py", "Decrypt"),
    ("Measurements", "Compare three audios (original, stego, after extraction): 19 computed parameters per pair, 5 charts, CSV and PDF", "dashboard/compare.py", "Compare 3 audios"),
    ("Measurements", "Steganalysis check and signature check of the stego file", "dashboard/extras.py", "Decrypt (security tests), Hide (sign)"),
    ("Reports", "PDF report of one run", "dashboard/pdf_report.py", "Decrypt"),
]


def overview():
    e = engine()
    avail = []
    for n in ("liboqs", "openssl", "pure-python"):
        try:
            e.F2.backend_banner(n)
            avail.append({"name": n, "available": True})
        except e.F2.FacadeError:
            avail.append({"name": n, "available": False})
    try:
        headline = e.F2.backend_banner("auto")
    except e.F2.FacadeError as exc:
        headline = str(exc)
    signing = bool(e.sig_available())
    return {"python": platform.python_version(), "system": platform.system(), "backends": avail, "headline": headline,
            "is_liboqs": "NOT the liboqs" not in headline,
            "warning": None if "NOT the liboqs" not in headline else "liboqs is not available here: timings are not headline results.",
            "signing": {"available": signing, "algorithm": "ML-DSA-65", "signature_bytes": e.signature_size() if signing else None,
                        "reason": None if signing else "needs liboqs"},
            "carriers": len(list_carriers()), "max_mb": MAX_MB, "ttl_minutes": TTL_SECONDS // 60,
            "levels": list(LEVELS), "modes": list(MODES),
            "steps": {"hide": "ML-KEM encapsulate to the receiver public key, HKDF gives the AES key and the placement key, AES encrypt, "
                              "build the container, place the bytes in the audio (DCT + QIM): stego WAV.",
                      "extract": "read the container from the audio, decapsulate with the secret key (passphrase), derive the same keys, "
                                 "decrypt and check integrity, release the file."},
            "features": [{"area": a, "what": w, "code": c, "where": s} for a, w, c, s in FEATURES]}


def carriers_dir():
    return os.path.join(ROOT, "audio", "carriers")


def list_carriers():
    from scipy.io import wavfile
    out = []
    d = carriers_dir()
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if name.lower().endswith(".wav"):
            rate, x = wavfile.read(os.path.join(d, name))
            out.append({"name": name, "bytes": os.path.getsize(os.path.join(d, name)), "rate": int(rate), "samples": int(len(x)),
                        "seconds": round(len(x) / rate, 2)})
    return out


def carrier_path(name):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.wav", name or ""):
        return None
    p = os.path.join(carriers_dir(), name)
    return p if os.path.isfile(p) else None


def _check_settings(level, mode):
    if level not in LEVELS:
        raise StegoError("level must be one of %s" % ", ".join(map(str, LEVELS)))
    if mode not in MODES:
        raise StegoError("mode must be one of %s" % ", ".join(MODES))
    if mode == "hybrid-x25519" and level != 768:
        raise StegoError("hybrid-x25519 is only available with ML-KEM-768")


def capacity(user_id, carrier_bytes, carrier_name, level, mode, gcm):
    """Room for a message in a carrier, in bytes."""
    e = engine()
    _check_settings(level, mode)
    run_id, path = new_dir(user_id, "cmp") if carrier_bytes else (None, None)
    try:
        if carrier_bytes:
            check_wav_upload(carrier_bytes, "The audio")
            _write(os.path.join(path, "carrier.wav"), carrier_bytes)
            src = os.path.join(path, "carrier.wav")
        else:
            src = carrier_path(carrier_name)
            if not src:
                raise StegoError("choose a clip or upload a WAV")
        try:
            return {"room_bytes": max(int(e.F.max_payload_bytes(src, level, mode, gcm)), 0)}
        except e.F.FacadeError as exc:
            raise StegoError(str(exc))
    finally:
        if path:
            shutil.rmtree(path, ignore_errors=True)


# ------------------------------------------------------------------ hide
def _signing_info(run_dir, run, stego_bytes):
    e = engine()
    if not e.sig_available():
        return {"available": False, "reason": "needs liboqs with ML-DSA-65, which is not available here"}
    vk, sk = e.X.S.generate_signing_keys()
    signature, sign_ms = e.X.sign_stego(sk, stego_bytes)
    ek_check = e.X.receiver_key_check(open(run["ek"], "rb").read()[7:], run["level"])
    _write(os.path.join(run_dir, "stego.sig"), signature)
    _write(os.path.join(run_dir, "sender.vk"), vk)
    info = {"available": True, "sign_ms": sign_ms, "signature_bytes": len(signature), "vk_bytes": len(vk),
            "fingerprint": e.X.S.fingerprint(vk), "ek_check": ek_check}
    _write(os.path.join(run_dir, "signing.json"), json.dumps(jsonable(info)).encode())
    return info


def hide(user_id, carrier_bytes, carrier_name, message, file_name, passphrase, level=768, mode="pqc", gcm=False):
    e = engine()
    _check_settings(level, mode)
    check_passphrase(passphrase, MIN_PASSPHRASE)
    if not message:
        raise StegoError("Type a message or choose a file to hide.")
    if carrier_bytes:
        check_wav_upload(carrier_bytes, "The audio")
    else:
        src = carrier_path(carrier_name)
        if not src:
            raise StegoError("Choose a clip or upload a WAV.")
        carrier_bytes = open(src, "rb").read()
    run_id, run_dir = new_dir(user_id, "hide")
    try:
        carrier = os.path.join(run_dir, "carrier.wav")
        _write(carrier, carrier_bytes)
        try:
            room = max(int(e.F.max_payload_bytes(carrier, level, mode, gcm)), 0)
            run = e.P.run_hide(carrier, message, run_dir, passphrase, level, mode, gcm, "auto", CHANNEL_ERROR)
        except e.F.FacadeError as exc:
            raise StegoError("Hide failed: %s" % exc)
        run["cover_bytes"] = carrier_bytes
        run["file_name"] = os.path.basename(file_name) if file_name else None
        record = json.loads(e.P.hide_record(run))
        stego_bytes = open(run["stego"], "rb").read()
        _write(os.path.join(run_dir, "record.json"), json.dumps(record).encode())
        for src_name, dst in ((os.path.basename(str(run["ek"])), "receiver.ek"), (os.path.basename(str(run["dk"])), "receiver.dk.enc")):
            if src_name != dst:
                os.replace(os.path.join(run_dir, src_name), os.path.join(run_dir, dst))
        run["ek"], run["dk"] = os.path.join(run_dir, "receiver.ek"), os.path.join(run_dir, "receiver.dk.enc")
        signing = _signing_info(run_dir, run, stego_bytes)
        banner = run["backend_banner"]
        names = ["stego.wav", "receiver.dk.enc", "receiver.ek"] + (["qkd_sim.key"] if run["qkd_file"] else []) + \
                (["stego.sig", "sender.vk"] if signing["available"] else [])
        samples = int(e.P.read_wav(carrier)[1].size)
        return jsonable({
            "run_id": run_id, "expires_in_minutes": TTL_SECONDS // 60,
            "backend": {"banner": banner, "is_liboqs": "NOT the liboqs" not in banner,
                        "warning": "liboqs is not available here, so these timings are not headline results." if "NOT the liboqs" in banner else None},
            "settings": {"level": run["level"], "mode": run["mode"], "gcm": run["gcm"], "cipher": "AES-GCM" if run["gcm"] else "AES-CBC + HMAC"},
            "cards": {"message_bytes": len(run["message"]), "header_bytes": len(run["header"]), "kem_ct_len": run["kem_ct_len"],
                      "hide_ms": sum(run["times_hide"].values()), "samples": samples, "room_bytes": room},
            "times_hide": run["times_hide"], "trace": run["trace"], "qkd": run["qkd_info"], "signing": signing,
            "stego_sha256": run["stego_sha"], "files": _file_list(user_id, "hide", run_id, names),
        })
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise


# ------------------------------------------------------------------ finding the hide that made a stego file
def _hide_for(user_id, stego_sha):
    d = user_dir(user_id)
    if not os.path.isdir(d):
        return None
    for name in sorted(os.listdir(d), reverse=True):
        rec = os.path.join(d, name, "record.json")
        if name.startswith("hide_") and os.path.isfile(rec):
            try:
                if json.load(open(rec)).get("stego_sha256") == stego_sha:
                    return os.path.join(d, name)
            except (OSError, ValueError):
                continue
    return None


def _read_optional(path):
    return open(path, "rb").read() if os.path.isfile(path) else None


def _message_view(data, file_name, dec_id):
    kind = "image" if data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff" else None
    text, truncated = None, False
    try:
        text = data.decode("utf-8")
        if len(text) > MAX_TEXT_CHARS:
            text, truncated = text[:MAX_TEXT_CHARS], True
        kind = kind or "text"
    except UnicodeDecodeError:
        kind = kind or "binary"
    name = os.path.basename(file_name) if file_name else (None if kind == "text" else "decrypted.bin")
    return {"kind": kind, "text": text if kind == "text" else None, "truncated": truncated, "bytes": len(data), "file_name": name,
            "download_url": "/stego/runs/dec/%s/files/decrypted.bin" % dec_id if (name or kind != "text") else None}


# ------------------------------------------------------------------ verify a signature
def verify_signature(stego_bytes, signature, vk):
    e = engine()
    if not e.sig_available():
        return {"available": False, "reason": "needs liboqs with ML-DSA-65, which is not available here"}
    ok, tampered_ok, ms = e.X.verify_stego(vk, stego_bytes, signature)
    return {"available": True, "valid": bool(ok), "tampered_accepted": bool(tampered_ok), "ms": ms, "fingerprint": e.X.S.fingerprint(vk)}


# ------------------------------------------------------------------ decrypt and measure
def decrypt(user_id, stego, dk, qkd, passphrase, signature=None, vk=None):
    e = engine()
    P, M, X = e.P, e.M, e.X
    check_wav_upload(stego, "The stego audio")
    check_passphrase(passphrase)
    if len(dk) > 200_000 or len(qkd or b"") > 100_000 or len(signature or b"") > 100_000 or len(vk or b"") > 100_000:
        raise StegoError("One of the key files is far larger than expected.", 413)
    dec_id, dec_dir = new_dir(user_id, "dec")
    try:
        stego_sha = sha256(stego)
        hide_dir = _hide_for(user_id, stego_sha)
        record = json.load(open(os.path.join(hide_dir, "record.json"))) if hide_dir else None
        cover = _read_optional(os.path.join(hide_dir, "carrier.wav")) if hide_dir else None
        message = _read_optional(os.path.join(hide_dir, "message.txt")) if hide_dir else None
        stego_path, dk_path, qkd_path = (os.path.join(dec_dir, n) for n in ("stego.wav", "receiver.dk.enc", "qkd.key"))
        _write(stego_path, stego)
        _write(dk_path, dk)
        if qkd:
            _write(qkd_path, qkd)
        try:
            res = P.decrypt(stego_path, dk_path, passphrase, qkd_path if qkd else None, "auto")
        except Exception as exc:                          # the teacher's messages carry no secrets
            raise StegoError("Decryption failed: %s" % exc, 400, trace=jsonable(getattr(exc, "trace", {})))
        finally:
            for p in (dk_path, qkd_path):                 # the secret key file is only needed while decrypting
                if os.path.isfile(p):
                    os.remove(p)
        gcm = res["trace"]["header"]["cipher"] == "AES-GCM"
        keys = res["_keys_for_analysis"]
        av = P.avalanche({"_keys_for_analysis": keys, "message": res["data"], "gcm": gcm, "carrier": stego_path})
        bits = None
        if record:
            bits = P.embedded_bit_errors(stego_path, keys, bytes.fromhex(record["header_hex"]), bytes.fromhex(record["body_hex"]))
        _write(os.path.join(dec_dir, "decrypted.bin"), res["data"])

        pair = None
        if cover:
            rate, x = P.read_wav(io.BytesIO(cover))
            _, y = P.read_wav(io.BytesIO(stego))
            pair = (rate, x, y)
        q = M.all_quality(pair[1], pair[2]) if pair else None
        imp = M.imperceptibility(pair[1], pair[2]) if pair else None
        msg_ber = M.ber(message, res["data"]) if message is not None else None
        qb, qb_eve = P.measure_qber(CHANNEL_ERROR, seed=7), P.measure_qber(CHANNEL_ERROR, eve=True, seed=7)
        steg = hist = None
        if pair:
            steg, (h0, h1) = X.steganalysis(pair[1], pair[2], res["trace"]["header"]["header_bytes"])
            edges = np.linspace(0, 0.5, len(h0) + 1)
            hist = {"x": ((edges[:-1] + edges[1:]) / 2).tolist(), "original": h0.tolist(), "stego": h1.tolist()}
        # signature: the files the person gave, else the ones made with this hide
        sig = signature or (_read_optional(os.path.join(hide_dir, "stego.sig")) if hide_dir else None)
        key = vk or (_read_optional(os.path.join(hide_dir, "sender.vk")) if hide_dir else None)
        signature_result = verify_signature(stego, sig, key) if (sig and key) else (
            {"available": e.sig_available(), "checked": False,
             "reason": "No signature given, so the sender is not verified. Decryption alone does not prove who sent it."}
            if e.sig_available() else {"available": False, "reason": "needs liboqs with ML-DSA-65, which is not available here"})
        banner = P.F.backend_banner("auto")
        unchanged = res["stego_sha_before"] == res["stego_sha_after"]
        times_hide = record["times_hide"] if record else {}
        report = {"header": res["trace"]["header"], "message_bytes": len(res["data"]), "stego_sha": res["stego_sha_after"], "quality": q,
                  "bits": bits, "ber_message": msg_ber, "qber": qb, "qber_eve": qb_eve, "avalanche": av, "imperceptibility": imp,
                  "time_hide": times_hide, "time_extract": res["times_extract"], "unchanged": unchanged, "steg": steg,
                  "signature": (signature_result["valid"], signature_result["tampered_accepted"], signature_result["ms"])
                  if signature_result.get("valid") is not None else None, "backend": banner}
        _write(os.path.join(dec_dir, "report.pdf"), e.PDF.build(report))
        message_view = _message_view(res["data"], (record or {}).get("file_name"), dec_id)
        return jsonable({
            "decrypt_id": dec_id, "expires_in_minutes": TTL_SECONDS // 60, "found_original": bool(pair),
            "message": message_view, "message_differs": (res["data"] != message) if message is not None else None,
            "backend": {"banner": banner, "is_liboqs": "NOT the liboqs" not in banner},
            "header": res["trace"]["header"], "quality": q, "imperceptibility": imp,
            "ber": {"embedded": {"wrong": bits[0], "total": bits[1], "rate": bits[0] / bits[1]} if bits else None, "message": msg_ber},
            "qber": {"simulation": qb, "eavesdropper": qb_eve, "channel_error": CHANNEL_ERROR},
            "avalanche": av, "times": {"hide": times_hide, "extract": res["times_extract"], "extract_total_ms": res["total_ms"]},
            "trace": res["trace"], "sender_trace": record["sender_trace"] if record else None,
            "steganalysis": {"rows": steg, "histogram": hist, "significant": [r for r in steg if r["p-value"] < 0.05]} if steg is not None else None,
            "signature": signature_result, "unchanged": unchanged, "stego_sha256": res["stego_sha_after"],
            "report_url": "/stego/runs/dec/%s/files/report.pdf" % dec_id,
        })
    except Exception:
        shutil.rmtree(dec_dir, ignore_errors=True)
        raise


def verify_for_decrypt(user_id, dec_id, signature, vk):
    path = file_path(user_id, "dec", dec_id, "stego.wav")
    if not path:
        raise StegoError("That decryption has expired. Decrypt again.", 404)
    return verify_signature(open(path, "rb").read(), signature, vk)


# ------------------------------------------------------------------ compare three audios
def compare(user_id, original, stego, dk, qkd, passphrase, secret=None, from_run=None):
    e = engine()
    P, M, C = e.P, e.M, e.C
    hide_dir = None
    if from_run:
        hide_dir = find_dir(user_id, "hide", from_run)
        if not hide_dir:
            raise StegoError("That hide has expired. Hide again, or upload the files.", 404)
        original = original or _read_optional(os.path.join(hide_dir, "carrier.wav"))
        stego = stego or _read_optional(os.path.join(hide_dir, "stego.wav"))
        dk = dk or _read_optional(os.path.join(hide_dir, "receiver.dk.enc"))
        qkd = qkd or _read_optional(os.path.join(hide_dir, "qkd_sim.key"))
        msg = _read_optional(os.path.join(hide_dir, "message.txt"))
        if secret is None and msg and C.is_wav(msg):
            secret = msg
    if not (original and stego and dk):
        raise StegoError("Give the original WAV, the stego WAV and the receiver's key file.")
    check_wav_upload(original, "The original cover")
    check_wav_upload(stego, "The stego file")
    if secret is not None:
        check_wav_upload(secret, "The original secret audio")
    check_passphrase(passphrase)
    cmp_id, cmp_dir = new_dir(user_id, "cmp")
    try:
        work = os.path.join(cmp_dir, "work")
        os.makedirs(work)
        for n, data in (("stego.wav", stego), ("receiver.dk.enc", dk)) + ((("qkd.key", qkd),) if qkd else ()):
            _write(os.path.join(work, n), data)
        try:
            res = P.decrypt(os.path.join(work, "stego.wav"), os.path.join(work, "receiver.dk.enc"), passphrase,
                            os.path.join(work, "qkd.key") if qkd else None, "auto")
        except Exception as exc:
            raise StegoError("Decryption failed: %s" % exc)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        rec = res["data"]
        try:
            rx, x = C.read_wav_bytes(original, "the original cover")
            ry, y = C.read_wav_bytes(stego, "the stego file")
            x, y, note = C.align(rx, x, ry, y)
        except C.CompareError as exc:
            raise StegoError(str(exc))
        rec_is_wav = C.is_wav(rec)
        z = rz = None
        warnings = [note] if note else []
        if rec_is_wav:
            try:
                rz, z = C.read_wav_bytes(rec, "the recovered hidden audio")
            except C.CompareError as exc:
                warnings.append("The recovered data is a WAV, but its numbers cannot be measured here: %s. Bytes are still compared." % exc)
        exact = None if secret is None else (hashlib.sha256(secret).digest() == hashlib.sha256(rec).digest())

        rows_a = C.parameters(x, y, rx)
        v = C.verdict(x, y)
        rows_b = []
        if exact is not None and z is not None and rec_is_wav:
            try:
                r0, s0 = C.read_wav_bytes(secret, "the original secret audio")
                s0, zz, _ = C.align(r0, s0, rz, z)
                rows_b = C.parameters(s0, zz, rz)
            except C.CompareError as exc:
                warnings.append("Original secret against recovered audio could not be measured: %s" % exc)
        props = [(stego_compare.NAMES[0], C.properties(x, rx, len(original))), (stego_compare.NAMES[1], C.properties(y, rx, len(stego)))]
        if z is not None:
            props.append((stego_compare.NAMES[2], C.properties(z, rz, len(rec))))
        facts = [("Recovered bytes", str(len(rec))), ("Recovered data is a WAV", "yes" if rec_is_wav else "no"),
                 ("Same as original secret", "not known" if exact is None else ("yes" if exact else "no")),
                 ("Extraction time (ms)", "%.0f" % res["total_ms"]), ("SHA-256 recovered", hashlib.sha256(rec).hexdigest()[:32] + "..."),
                 ("Stego unchanged by extraction", "yes" if res["stego_sha_before"] == res["stego_sha_after"] else "no")]
        _write(os.path.join(cmp_dir, "cover.wav"), original)
        _write(os.path.join(cmp_dir, "stego.wav"), stego)
        if rec_is_wav:
            _write(os.path.join(cmp_dir, "recovered.wav"), rec)
        if secret is not None:
            _write(os.path.join(cmp_dir, "secret.wav"), secret)
        _write(os.path.join(cmp_dir, "parameters.csv"), stego_compare.csv_bytes(stego_compare.csv_sections(rows_a, rows_b, props)))
        _write(os.path.join(cmp_dir, "report.pdf"), stego_compare.build_pdf(e.PDF, facts, rows_a, rows_b, props, x, y, rx))

        message = None
        if not rec_is_wav:
            message = _message_view(rec, None, cmp_id)
            _write(os.path.join(cmp_dir, "decrypted.bin"), rec)
            message["download_url"] = "/stego/runs/cmp/%s/files/decrypted.bin" % cmp_id
        g = {r[1]: r for r in rows_a}
        names = ["cover.wav", "stego.wav"] + (["recovered.wav"] if rec_is_wav else []) + (["secret.wav"] if secret is not None else []) + \
                (["decrypted.bin"] if message else []) + ["parameters.csv", "report.pdf"]
        return jsonable({
            "compare_id": cmp_id, "expires_in_minutes": TTL_SECONDS // 60,
            "cards": {"recovered_bytes": len(rec), "recovered_is_wav": rec_is_wav, "same_as_secret": exact, "extraction_ms": res["total_ms"],
                      "snr_db": g["SNR"][2], "psnr_db": g["PSNR"][2], "ssim": g["SSIM"][2], "changed_percent": g["Changed samples (percent)"][2]},
            "verdict": v, "warnings": warnings, "message": message,
            "recovered_sha256": hashlib.sha256(rec).hexdigest(), "stego_unchanged": res["stego_sha_before"] == res["stego_sha_after"],
            "rows_a": [dict(zip(("group", "name", "value", "unit", "meaning", "threshold", "result"), r)) for r in rows_a],
            "rows_b": [dict(zip(("group", "name", "value", "unit", "meaning", "threshold", "result"), r)) for r in rows_b],
            "properties": {"names": [p[0] for p in props],
                           "rows": [{"name": n, "unit": u, "values": [p[1][i][1] for p in props]} for i, (n, _, u) in enumerate(props[0][1])]},
            "charts": stego_compare.chart_data(C, x, y, z, rx, rz),
            "waveform": stego_compare.window(x, y, rx, 0.0, min(50, max(10, len(x) / rx * 1000))),
            "files": _file_list(user_id, "cmp", cmp_id, names),
        })
    except Exception:
        shutil.rmtree(cmp_dir, ignore_errors=True)
        raise


def waveform_window(user_id, cmp_id, start_s, ms):
    e = engine()
    base = find_dir(user_id, "cmp", cmp_id)
    if not base:
        raise StegoError("That comparison has expired. Compare again.", 404)
    rx, x = e.C.read_wav_bytes(open(os.path.join(base, "cover.wav"), "rb").read(), "the cover")
    ry, y = e.C.read_wav_bytes(open(os.path.join(base, "stego.wav"), "rb").read(), "the stego file")
    x, y, _ = e.C.align(rx, x, ry, y)
    return jsonable(stego_compare.window(x, y, rx, max(0.0, start_s), max(1.0, min(ms, 2000.0))))


def demo_secret():
    return stego_compare.demo_wav()
