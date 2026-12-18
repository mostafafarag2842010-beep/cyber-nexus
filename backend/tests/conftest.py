"""Test configuration — isolated SQLite DB + data dir per test session."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="cnx-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{TMP}/test.db"
os.environ["DATA_DIR"] = str(TMP / "data")
os.environ["DEMO_MODE"] = "false"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "Test!Passw0rd"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@cybernexus.io"
os.environ["ENVIRONMENT"] = "test"
os.environ["RATE_LIMIT_PER_MINUTE"] = "10000"
os.environ["HTTP_TRUST_ENV"] = "false"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def admin_token(client):
    resp = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Test!Passw0rd"})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture(scope="session")
def auth(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture(scope="session")
def tenant(client, auth):
    """Client -> approved project -> authorised asset."""
    c = client.post("/api/v1/clients", headers=auth, json={
        "name": "Test Corp", "code": "TCORP", "contact_email": "soc@example.com",
    }).json()
    client.post(f"/api/v1/clients/{c['id']}/authorize", headers=auth, json={"doc_ref": "AUTH-TEST-001"})
    p = client.post("/api/v1/projects", headers=auth, json={
        "client_id": c["id"], "name": "Perimeter Test", "code": "TCORP-01",
    }).json()
    a = client.post(f"/api/v1/projects/{p['id']}/assets", headers=auth, json={
        "name": "Local lab", "asset_type": "ip", "value": "127.0.0.1",
        "authorized": True, "authorization_ref": "AUTH-TEST-001",
    }).json()
    client.post(f"/api/v1/projects/{p['id']}/submit", headers=auth)
    client.post(f"/api/v1/projects/{p['id']}/approve", headers=auth)
    return {"client": c, "project": p, "asset": a}


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    from app.runner import shutdown

    shutdown()
    shutil.rmtree(TMP, ignore_errors=True)
