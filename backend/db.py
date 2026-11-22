"""
db.py - database settings.

Day 1: only the settings live here. Day 2 adds the SQLAlchemy engine, session,
and the models (users, projects, scans, findings) next to these constants.
"""
import os

DATABASE_URL = os.environ.get("PQC_DATABASE_URL", "sqlite:///./pqc_web.db")
