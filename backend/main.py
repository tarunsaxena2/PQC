"""
main.py - FastAPI app for the PQC Migration Advisor.

Run from the repo root:   uvicorn backend.main:app --reload
Contract (interactive):   http://localhost:8000/docs   (use "Authorize" to paste a login token)
"""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .db import init_db
from .routers import auth, findings, health, projects, scans
from .security import USING_DEV_SECRET


@asynccontextmanager
async def lifespan(app):
    init_db()
    if USING_DEV_SECRET:
        logging.getLogger("uvicorn.error").warning(
            "PQC_SECRET_KEY is not set: using the built-in development secret. Set it before deploying.")
    yield


app = FastAPI(
    title="PQC Migration Advisor API",
    version="0.2.0",
    description=("Scan a project for quantum-vulnerable cryptography, rank it by risk, and migrate it. "
                 "Accounts and projects are real (Day 2); scans and findings still return mock data."),
    lifespan=lifespan,
)

# The Vite dev server (React) runs on :5173.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (health.router, auth.router, projects.router, scans.router, findings.router):
    app.include_router(r)
