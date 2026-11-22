"""
main.py - FastAPI app for the PQC Migration Advisor.

Run from the repo root:   uvicorn backend.main:app --reload
Contract (interactive):   http://localhost:8000/docs
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .routers import auth, findings, health, projects, scans

app = FastAPI(
    title="PQC Migration Advisor API",
    version="0.1.0",
    description=("Scan a project for quantum-vulnerable cryptography, rank it by risk, "
                 "and migrate it. Day 1: the contract with mock data; real engine from Day 4."),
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
