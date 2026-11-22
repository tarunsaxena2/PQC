"""
security.py - password hashing (bcrypt) and access tokens (JWT, HS256).

Set PQC_SECRET_KEY in any real deployment. The built-in default exists only so a fresh
checkout runs; anyone who knows it can forge tokens.
"""
import os
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import bcrypt
import jwt

SECRET_KEY = os.environ.get("PQC_SECRET_KEY", "dev-only-secret-change-me-before-deploying-0123456789")
USING_DEV_SECRET = "PQC_SECRET_KEY" not in os.environ
ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = int(os.environ.get("PQC_TOKEN_MINUTES", "60"))
MAX_PASSWORD_BYTES = 72                      # bcrypt only uses the first 72 bytes


def hash_password(password):
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ValueError("password longer than %d bytes" % MAX_PASSWORD_BYTES)
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def verify_password(password, password_hash):
    raw = password.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:        # never let a long input match a truncated hash
        return False
    try:
        return bcrypt.checkpw(raw, password_hash.encode("ascii"))
    except ValueError:
        return False


@lru_cache(maxsize=1)
def dummy_hash():
    """A valid hash nobody has the password for. Login checks against it when the email is unknown,
    so a wrong email and a wrong password take about the same time."""
    return hash_password("not-a-real-password")


def create_access_token(user_id, minutes=None):
    now = datetime.now(timezone.utc)
    life = ACCESS_TOKEN_MINUTES if minutes is None else minutes
    payload = {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=life)}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token):
    """Returns the payload, or raises jwt.PyJWTError (bad signature, expired, malformed)."""
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
