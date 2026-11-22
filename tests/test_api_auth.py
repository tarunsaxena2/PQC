"""Week 1, Day 2: accounts, bcrypt, JWT, protected endpoints, per-user projects."""
from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import register

PW = "correct horse"


# ---------- security helpers (no web server) ----------

def test_password_hash_is_bcrypt_and_verifies():
    pytest.importorskip("bcrypt")
    from backend.security import hash_password, verify_password
    h = hash_password(PW)
    assert h != PW and h.startswith("$2")
    assert verify_password(PW, h) is True
    assert verify_password("wrong password", h) is False
    assert hash_password(PW) != h                       # salted: same password, different hash


def test_long_passwords_never_match_a_truncated_hash():
    pytest.importorskip("bcrypt")
    from backend.security import hash_password, verify_password
    base = "a" * 72
    h = hash_password(base)
    assert verify_password(base, h) is True
    assert verify_password(base + "extra", h) is False
    with pytest.raises(ValueError):
        hash_password(base + "x")


def test_token_round_trip_and_expiry():
    pytest.importorskip("jwt")
    import jwt
    from backend.security import create_access_token, decode_token
    assert decode_token(create_access_token(42))["sub"] == "42"
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(create_access_token(42, minutes=-1))


# ---------- signup and login ----------

def test_signup_returns_user_without_password(api_client):
    r = api_client.post("/auth/signup", json={"email": "A@Example.com", "password": PW})
    assert r.status_code == 201
    body = r.json()
    assert body["email"] == "a@example.com"             # stored lower-case
    assert "password" not in body and "password_hash" not in body


def test_password_is_stored_hashed(api_client):
    from sqlalchemy import select
    from backend import models
    from backend.db import get_db
    from backend.main import app
    api_client.post("/auth/signup", json={"email": "h@example.com", "password": PW})
    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.scalar(select(models.User).where(models.User.email == "h@example.com"))
        assert user.password_hash != PW and user.password_hash.startswith("$2")
    finally:
        db.close()


def test_duplicate_email_is_rejected_case_insensitively(api_client):
    assert api_client.post("/auth/signup", json={"email": "d@example.com", "password": PW}).status_code == 201
    assert api_client.post("/auth/signup", json={"email": "D@EXAMPLE.COM", "password": PW}).status_code == 409


def test_password_rules(api_client):
    too_short = api_client.post("/auth/signup", json={"email": "s@example.com", "password": "short"})
    too_long = api_client.post("/auth/signup", json={"email": "l@example.com", "password": "x" * 73})
    multibyte = api_client.post("/auth/signup", json={"email": "m@example.com", "password": "é" * 40})   # 80 bytes
    assert too_short.status_code == too_long.status_code == multibyte.status_code == 422


def test_login_gives_a_token_and_me_works(api_client):
    headers = register(api_client, "me@example.com")
    r = api_client.get("/auth/me", headers=headers)
    assert r.status_code == 200 and r.json()["email"] == "me@example.com"


def test_wrong_password_and_unknown_email_look_the_same(api_client):
    api_client.post("/auth/signup", json={"email": "x@example.com", "password": PW})
    wrong = api_client.post("/auth/login", json={"email": "x@example.com", "password": "not the password"})
    unknown = api_client.post("/auth/login", json={"email": "nobody@example.com", "password": PW})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


# ---------- protected endpoints ----------

PROTECTED = ["/projects", "/auth/me", "/scans/1", "/scans/1/findings", "/findings/1"]


@pytest.mark.parametrize("path", PROTECTED)
def test_endpoints_need_a_token(api_client, path):
    r = api_client.get(path)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("path", PROTECTED)
def test_garbage_token_is_rejected(api_client, path):
    assert api_client.get(path, headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_expired_token_is_rejected(api_client):
    from backend.security import create_access_token
    register(api_client)
    old = create_access_token(1, minutes=-1)
    assert api_client.get("/projects", headers={"Authorization": "Bearer " + old}).status_code == 401


def test_token_signed_with_another_secret_is_rejected(api_client):
    import jwt
    register(api_client)
    now = datetime.now(timezone.utc)
    forged = jwt.encode({"sub": "1", "exp": now + timedelta(hours=1)}, "some other secret", algorithm="HS256")
    assert api_client.get("/projects", headers={"Authorization": "Bearer " + forged}).status_code == 401


# ---------- projects ----------

def test_projects_start_empty_then_show_what_was_created(auth_client):
    assert auth_client.get("/projects").json() == []
    r = auth_client.post("/projects", json={"name": "  my repo  "})
    assert r.status_code == 201 and r.json()["name"] == "my repo"
    listed = auth_client.get("/projects").json()
    assert [p["name"] for p in listed] == ["my repo"]


def test_empty_project_name_is_rejected(auth_client):
    assert auth_client.post("/projects", json={"name": ""}).status_code == 422


def test_users_cannot_see_each_others_projects(api_client):
    alice = register(api_client, "alice@example.com")
    bob = register(api_client, "bob@example.com")
    api_client.post("/projects", json={"name": "alice-only"}, headers=alice)
    assert [p["name"] for p in api_client.get("/projects", headers=alice).json()] == ["alice-only"]
    assert api_client.get("/projects", headers=bob).json() == []
