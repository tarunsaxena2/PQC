"""
main.py - FastAPI app for the PQC Migration Advisor.

Run from the repo root:   uvicorn backend.main:app --reload
Contract (interactive):   http://localhost:8000/docs   (use "Authorize" to paste a login token)
"""
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import migration_runner, scan_runner, uploads
from .db import SessionLocal, init_db
from .routers import auth, dashboard, findings, health, migrate, mlkem, projects, reports, roadmap, scans, stego
from .security import USING_DEV_SECRET


@asynccontextmanager
async def lifespan(app):
    init_db()
    with SessionLocal() as db:
        scan_runner.fail_interrupted_scans(db)
        migration_runner.fail_interrupted_migrations(db)
    if USING_DEV_SECRET:
        logging.getLogger("uvicorn.error").warning(
            "PQC_SECRET_KEY is not set: using the built-in development secret. Set it before deploying.")
    yield


app = FastAPI(
    title="PQC Migration Advisor API",
    version="0.7.0",
    description=("Scan a project for quantum-vulnerable cryptography, rank it by risk, and migrate it. "
                 "Accounts, projects, ZIP upload, scans, findings, migration, roadmap, reports, the ML-KEM demo and the Stego Lab are real."),
    lifespan=lifespan,
)

@app.middleware("http")
async def reject_huge_bodies(request, call_next):
    """Refuse an oversized upload from its Content-Length header, before the body is read.
    (The upload code also counts the real size, which covers chunked uploads without the header.)"""
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > uploads.MAX_UPLOAD_BYTES + 1024 * 1024:
        return JSONResponse(status_code=413, content={"detail": "upload is too large"})
    return await call_next(request)


# PQC_CORS_ORIGINS (comma separated) adds origins; the Docker setup serves the UI and the API from one origin, so it needs none.
_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"] + [o.strip() for o in os.environ.get("PQC_CORS_ORIGINS", "").split(",") if o.strip()]

# Added after the size check, so CORS wraps it and the browser can read a 413.
# The Vite dev server (React) runs on :5173.
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (health.router, auth.router, projects.router, scans.router, findings.router, migrate.router, roadmap.router, reports.router, mlkem.router, dashboard.router, stego.router):
    app.include_router(r)
