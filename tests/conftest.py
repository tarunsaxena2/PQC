"""Shared fixtures for the web API tests. Each test gets a fresh in-memory database, so tests never
touch pqc_web.db or backend/uploads and never see each other's users. Skipped when the web packages are not installed
(pip install -r requirements-backend.txt)."""
import pytest


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    for name in ("fastapi", "httpx", "sqlalchemy", "bcrypt", "jwt"):
        pytest.importorskip(name)
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from backend import migration_runner, models, scan_runner, uploads  # noqa: F401  (models registers the tables)
    from backend.db import Base, get_db
    from backend.main import app

    monkeypatch.setattr(uploads, "UPLOAD_ROOT", str(tmp_path / "uploads"))   # never write into backend/uploads
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(scan_runner, "SessionLocal", Session)       # the background task uses the test database too
    monkeypatch.setattr(migration_runner, "SessionLocal", Session)
    yield TestClient(app)
    app.dependency_overrides.clear()
    engine.dispose()


def register(client, email="tester@example.com", password="correct horse"):
    """Sign up and log in. Returns the Authorization header for that user."""
    r = client.post("/auth/signup", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


@pytest.fixture
def auth_client(api_client):
    api_client.headers.update(register(api_client))
    return api_client
