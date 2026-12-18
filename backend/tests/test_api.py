"""API-level tests: auth, RBAC, scope, jobs, reports, audit."""
from __future__ import annotations

import time


def test_health(client):
    assert client.get("/api/v1/health").json()["status"] == "ok"


def test_login_rejects_bad_credentials(client):
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_me_and_mfa_setup(client, auth):
    me = client.get("/api/v1/auth/me", headers=auth).json()
    assert me["role"] == "admin"
    setup = client.post("/api/v1/auth/mfa/setup", headers=auth).json()
    assert len(setup["secret"]) >= 16
    assert setup["qr"].startswith("data:image/png;base64,")


def test_client_authorisation_flow(client, auth):
    c = client.post("/api/v1/clients", headers=auth, json={"name": "Auth Flow Ltd", "code": "AFL"}).json()
    assert c["authorization_signed_at"] is None
    authd = client.post(f"/api/v1/clients/{c['id']}/authorize", headers=auth, json={"doc_ref": "LOA-777"}).json()
    assert authd["authorization_signed_at"] is not None


def test_cannot_approve_project_without_client_authorisation(client, auth):
    c = client.post("/api/v1/clients", headers=auth, json={"name": "No Auth Co", "code": "NAC"}).json()
    p = client.post("/api/v1/projects", headers=auth, json={"client_id": c["id"], "name": "Project X", "code": "NAC-1"}).json()
    client.post(f"/api/v1/projects/{p['id']}/assets", headers=auth, json={
        "name": "a", "asset_type": "ip", "value": "10.1.1.1", "authorized": True, "authorization_ref": "X"})
    client.post(f"/api/v1/projects/{p['id']}/submit", headers=auth)
    r = client.post(f"/api/v1/projects/{p['id']}/approve", headers=auth)
    assert r.status_code == 409


def test_scope_check_allows_and_denies(client, auth, tenant):
    ok = client.post("/api/v1/scope/check", headers=auth, json={
        "project_id": tenant["project"]["id"], "target": "127.0.0.1"}).json()
    assert ok["allowed"] is False  # loopback is denied by policy
    deny = client.post("/api/v1/scope/check", headers=auth, json={
        "project_id": tenant["project"]["id"], "target": "8.8.8.8"}).json()
    assert deny["allowed"] is False


def test_scan_out_of_scope_is_denied(client, auth, tenant):
    r = client.post("/api/v1/scans", headers=auth, json={
        "project_id": tenant["project"]["id"], "module": "web", "target": "https://google.com"})
    assert r.status_code == 403
    assert "النطاق" in r.json()["detail"]


def test_scan_job_lifecycle_local_target(client, auth, tenant):
    """Artefact-based module: no network egress required, exercises the full job pipeline."""
    rules = "-A INPUT -s 0.0.0.0/0 -p tcp --dport 3389 -j ACCEPT\n"
    r = client.post("/api/v1/scans", headers=auth, json={
        "project_id": tenant["project"]["id"], "module": "firewall",
        "params": {"ruleset": rules}})
    assert r.status_code == 202, r.text
    job_id = r.json()["id"]
    for _ in range(30):
        job = client.get(f"/api/v1/scans/{job_id}", headers=auth).json()
        if job["status"] in ("completed", "failed"):
            break
        time.sleep(0.5)
    assert job["status"] == "completed", job
    assert job["findings_count"] >= 1
    findings = client.get(f"/api/v1/scans/{job_id}/findings", headers=auth).json()
    assert findings and findings[0]["category"] == "firewall"


def test_test_data_generation_and_download(client, auth, tenant):
    r = client.post("/api/v1/tools/test-data", headers=auth, json={
        "dataset": "customers", "count": 12, "seed": 3, "formats": ["json", "csv", "sql"],
        "name": "customers-demo", "project_id": tenant["project"]["id"]})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["records"] == 12
    assert body["summary"]["synthetic"] is True
    dl = client.get(body["downloads"]["csv"].replace("/api/v1", "/api/v1"), headers=auth)
    assert dl.status_code == 200
    assert "_synthetic" in dl.text.splitlines()[0]


def test_report_generation(client, auth, tenant):
    r = client.post("/api/v1/reports", headers=auth, json={
        "project_id": tenant["project"]["id"], "title": "Test Report", "formats": ["html", "json", "pdf"]})
    assert r.status_code == 201, r.text
    body = r.json()
    assert "html" in body["formats"]
    dl = client.get(body["downloads"]["html"], headers=auth)
    assert dl.status_code == 200 and "تقرير فني" in dl.text
    pdf = client.get(body["downloads"]["pdf"], headers=auth)
    assert pdf.status_code == 200
    assert pdf.content[:4] == b"%PDF"


def test_findings_filter_and_update(client, auth, tenant):
    listing = client.get(f"/api/v1/findings?project_id={tenant['project']['id']}", headers=auth).json()
    assert listing["total"] >= 1
    fid = listing["items"][0]["id"]
    upd = client.patch(f"/api/v1/findings/{fid}", headers=auth, json={"status": "fixed", "assignee": "soc"})
    assert upd.status_code == 200 and upd.json()["status"] == "fixed"


def test_rbac_blocks_pentester_from_user_admin(client, auth):
    created = client.post("/api/v1/users", headers=auth, json={
        "email": "pentester@example.com", "username": "pentester1",
        "password": "Str0ng!Passw0rd", "role": "pentester"}).json()
    token = client.post("/api/v1/auth/login", json={
        "username": "pentester1", "password": "Str0ng!Passw0rd"}).json()["access_token"]
    r = client.post("/api/v1/users", headers={"Authorization": f"Bearer {token}"}, json={
        "email": "x@example.com", "username": "x1", "password": "Str0ng!Passw0rd", "role": "admin"})
    assert r.status_code == 403
    assert created["role"] == "pentester"


def test_unauthenticated_access_rejected(client):
    assert client.get("/api/v1/findings").status_code == 401


def test_audit_trail_records_actions(client, auth):
    logs = client.get("/api/v1/audit?size=100", headers=auth).json()
    actions = [item["action"] for item in logs["items"]]
    assert any(a.startswith("scan.") for a in actions)
    assert any(a == "auth.login" for a in actions)


def test_dashboard_overview(client, auth, tenant):
    d = client.get("/api/v1/dashboard/overview", headers=auth).json()
    assert d["projects"] >= 1
    assert "by_severity" in d
    assert isinstance(d["trend"], list) and len(d["trend"]) == 14


def test_api_key_auth_flow(client, auth):
    key = client.post("/api/v1/auth/api-keys", headers=auth, json={"name": "ci", "scopes": []}).json()
    r = client.get("/api/v1/projects", headers={"X-API-Key": key["api_key"]})
    assert r.status_code == 200
    client.delete(f"/api/v1/auth/api-keys/{key['id']}", headers=auth)
    assert client.get("/api/v1/projects", headers={"X-API-Key": key["api_key"]}).status_code == 401
