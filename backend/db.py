"""
db.py - SQLAlchemy engine, session and base class.

    DATABASE_URL   PQC_DATABASE_URL env var, default: a SQLite file next to where the server runs
    get_db()       FastAPI dependency: one session per request
    init_db()      creates the tables (called when the app starts)
"""
import os

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = os.environ.get("PQC_DATABASE_URL", "sqlite:///./pqc_web.db")

# SQLite objects are used from FastAPI's worker threads, so the same-thread check must be off.
_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    from . import models  # noqa: F401  (importing registers the tables on Base)
    Base.metadata.create_all(bind=engine)
