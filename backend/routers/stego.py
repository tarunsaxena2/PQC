"""
Stego Lab: hide a message in audio with ML-KEM keys, take it out again, and measure both.

The engine is the PQC-Final project's own code (audio_stego/), see backend/stego_service.py. Everything needs a login. Files are
kept for a few minutes in a folder of the person's own and then deleted; the passphrase is never stored.
"""
import mimetypes
import os
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, stego_service as svc
from ..db import get_db
from ..deps import get_current_user

router = APIRouter(tags=["stego"], dependencies=[Depends(get_current_user)])

WAV_MAX = svc.MAX_MB * 1024 * 1024
SMALL_MAX = 200_000


def _read(upload: Optional[UploadFile], limit, label):
    """Whole upload as bytes, or None when nothing was sent. Refuses anything over `limit` without reading all of it."""
    if upload is None or not upload.filename:
        return None
    data = upload.file.read(limit + 1)
    if len(data) > limit:
        raise svc.StegoError("%s is larger than %s." % (label, "%d MB" % (limit // (1024 * 1024)) if limit >= 1024 * 1024 else "%d KB" % (limit // 1024)), 413)
    return data


def _fail(exc: svc.StegoError):
    body = {"detail": str(exc)}
    if exc.trace:
        body["trace"] = exc.trace
    return JSONResponse(status_code=exc.status, content=body)


def _log(db, user, kind, ok, level=None, mode=None, backend=None, psnr=None, ber=None, ms=None, note=None):
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else None      # noqa: E731  ("infinite" is a string)
    db.add(models.StegoRun(user_id=user.id, kind=kind, ok=ok, level=level, mode=mode, backend=backend, psnr=num(psnr), ber=num(ber), ms=num(ms),
                           note=(note or "")[:200] or None))
    db.commit()


def _backend_name(info):
    return "liboqs" if info and info.get("is_liboqs") else "not liboqs"


@router.get("/stego/overview")
def overview():
    return svc.jsonable(svc.overview())


@router.get("/stego/carriers")
def carriers():
    return svc.list_carriers()


@router.get("/stego/carriers/{name}/audio")
def carrier_audio(name: str):
    path = svc.carrier_path(name)
    if not path:
        raise HTTPException(404, "no such clip")
    return FileResponse(path, media_type="audio/wav")


@router.get("/stego/demo-secret.wav")
def demo_secret():
    return Response(svc.demo_secret(), media_type="audio/wav", headers={"Content-Disposition": 'attachment; filename="secret_demo.wav"'})


@router.post("/stego/capacity")
def capacity(level: int = Form(768), mode: str = Form("pqc"), gcm: bool = Form(False), carrier_name: Optional[str] = Form(None),
             carrier: Optional[UploadFile] = File(None), user: models.User = Depends(get_current_user)):
    try:
        return svc.capacity(user.id, _read(carrier, WAV_MAX, "The audio"), carrier_name, level, mode, gcm)
    except svc.StegoError as exc:
        return _fail(exc)


@router.post("/stego/hide")
def hide(passphrase: str = Form(...), level: int = Form(768), mode: str = Form("pqc"), gcm: bool = Form(False),
         message_text: Optional[str] = Form(None), carrier_name: Optional[str] = Form(None),
         carrier: Optional[UploadFile] = File(None), file: Optional[UploadFile] = File(None),
         user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        data = _read(file, WAV_MAX, "The file to hide")
        message, name = (data, file.filename) if data else ((message_text or "").encode("utf-8"), None)
        out = svc.hide(user.id, _read(carrier, WAV_MAX, "The audio"), carrier_name, message, name, passphrase, level, mode, gcm)
    except svc.StegoError as exc:
        _log(db, user, "hide", False, level, mode, note=str(exc))
        return _fail(exc)
    _log(db, user, "hide", True, level, mode, _backend_name(out["backend"]), ms=out["cards"]["hide_ms"])
    return out


@router.post("/stego/decrypt")
def decrypt(passphrase: str = Form(...), stego: UploadFile = File(...), dk: UploadFile = File(...), qkd: Optional[UploadFile] = File(None),
            signature: Optional[UploadFile] = File(None), vk: Optional[UploadFile] = File(None),
            user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        out = svc.decrypt(user.id, _read(stego, WAV_MAX, "The stego audio"), _read(dk, SMALL_MAX, "The key file"), _read(qkd, SMALL_MAX, "The QKD file"),
                          passphrase, _read(signature, SMALL_MAX, "The signature"), _read(vk, SMALL_MAX, "The verification key"))
    except svc.StegoError as exc:
        _log(db, user, "decrypt", False, note=str(exc))
        return _fail(exc)
    h = out["header"]
    _log(db, user, "decrypt", True, h.get("level"), h.get("mode"), _backend_name(out["backend"]), (out["quality"] or {}).get("PSNR_dB"),
         (out["ber"]["embedded"] or {}).get("rate"), out["times"]["extract_total_ms"])
    return out


@router.post("/stego/verify")
def verify(decrypt_id: str = Form(...), signature: UploadFile = File(...), vk: UploadFile = File(...), user: models.User = Depends(get_current_user)):
    try:
        return svc.verify_for_decrypt(user.id, decrypt_id, _read(signature, SMALL_MAX, "The signature"), _read(vk, SMALL_MAX, "The verification key"))
    except svc.StegoError as exc:
        return _fail(exc)


@router.post("/stego/compare")
def compare(passphrase: str = Form(...), from_run: Optional[str] = Form(None), original: Optional[UploadFile] = File(None),
            stego: Optional[UploadFile] = File(None), dk: Optional[UploadFile] = File(None), qkd: Optional[UploadFile] = File(None),
            secret: Optional[UploadFile] = File(None), user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        out = svc.compare(user.id, _read(original, WAV_MAX, "The original cover"), _read(stego, WAV_MAX, "The stego file"),
                          _read(dk, SMALL_MAX, "The key file"), _read(qkd, SMALL_MAX, "The QKD file"), passphrase,
                          _read(secret, WAV_MAX, "The secret audio"), from_run)
    except svc.StegoError as exc:
        _log(db, user, "compare", False, note=str(exc))
        return _fail(exc)
    _log(db, user, "compare", True, psnr=out["cards"]["psnr_db"], ms=out["cards"]["extraction_ms"])
    return out


@router.get("/stego/compare/{compare_id}/waveform")
def waveform(compare_id: str, start_s: float = Query(0.0, ge=0), ms: float = Query(50.0, gt=0, le=2000), user: models.User = Depends(get_current_user)):
    try:
        return svc.waveform_window(user.id, compare_id, start_s, ms)
    except svc.StegoError as exc:
        return _fail(exc)


@router.get("/stego/runs/{kind}/{run_id}/files/{name}")
def download(kind: str, run_id: str, name: str, user: models.User = Depends(get_current_user)):
    path = svc.file_path(user.id, kind, run_id, name)
    if not path:
        raise HTTPException(404, "That file is not there (it may have expired).")
    inline = name.endswith(".wav") or name.endswith(".pdf")
    media = {"report.pdf": "application/pdf", "parameters.csv": "text/csv"}.get(name) or ("audio/wav" if name.endswith(".wav") else "application/octet-stream")
    return FileResponse(path, media_type=media, filename=name,
                        content_disposition_type="inline" if inline and name.endswith(".wav") else "attachment")


@router.delete("/stego/runs/{kind}/{run_id}", status_code=204)
def delete_run(kind: str, run_id: str, user: models.User = Depends(get_current_user)):
    if not svc.delete_run(user.id, kind, run_id):
        raise HTTPException(404, "no such run")
    return Response(status_code=204)


@router.get("/stego/history")
def history(limit: int = Query(20, ge=1, le=100), user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(models.StegoRun).where(models.StegoRun.user_id == user.id).order_by(models.StegoRun.id.desc()).limit(limit)).all()
    return [{"id": r.id, "kind": r.kind, "created_at": r.created_at, "level": r.level, "mode": r.mode, "backend": r.backend, "ok": r.ok,
             "psnr": r.psnr, "ber": r.ber, "ms": r.ms, "note": r.note} for r in rows]
