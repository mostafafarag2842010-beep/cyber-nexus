"""Bootstrap: schema creation, seed data, first admin account."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from .database import SessionLocal, init_db
from .engines.vuln import seed_payloads
from .models import Asset, Client, Project, User, VulnIntel
from .security import hash_password
from .settings import settings


def seed_vuln_intel(db) -> int:
    added = 0
    for item in seed_payloads():
        if db.scalar(select(VulnIntel).where(VulnIntel.cve_id == item["cve_id"])):
            continue
        db.add(VulnIntel(**item))
        added += 1
    db.commit()
    return added


def ensure_admin(db) -> str | None:
    """Create the first administrator. Returns the generated password, if any."""
    email = settings.bootstrap_admin_email or "admin@cybernexus.io"
    existing = db.scalar(select(User).where(User.role == "admin"))
    if existing:
        return None
    password = settings.bootstrap_admin_password or f"Cnx!{secrets.token_urlsafe(12)}"
    user = User(
        email=email,
        username="admin",
        full_name="Platform Administrator",
        role="admin",
        password_hash=hash_password(password),
        mfa_enabled=False,
    )
    db.add(user)
    db.commit()
    out = Path(settings.data_dir) / "initial_admin.txt"
    out.write_text(
        f"CYBER NEXUS initial administrator\nusername: admin\nemail: {email}\npassword: {password}\n"
        f"generated: {datetime.now(timezone.utc).isoformat()}\n"
        "Change this password immediately after first login and enable MFA.\n",
        encoding="utf-8",
    )
    try:
        out.chmod(0o600)
    except OSError:
        pass
    return password


def seed_demo(db) -> None:
    """Non-destructive demo tenant pointing only at public test targets."""
    if db.scalar(select(Client).where(Client.code == "DEMO")):
        return
    client = Client(
        name="Demo Corporation (Testing)",
        code="DEMO",
        contact_name="Security Team",
        contact_email="security@example.com",
        industry="Technology",
        authorization_signed_at=datetime.now(timezone.utc),
        authorization_doc_ref="DEMO-AUTH-2026-001",
        notes="Tenant تجريبي — الأصول تشير إلى أهداف اختبار عامة مخصصة للفحص.",
    )
    db.add(client)
    db.flush()
    project = Project(
        client_id=client.id,
        name="External Attack Surface Baseline",
        code="DEMO-ASM-01",
        description="تقييم أولي لسطح الهجوم الخارجي على أهداف اختبار عامة.",
        status="approved",
        approved_at=datetime.now(timezone.utc),
        start_date=datetime.now(timezone.utc),
        end_date=datetime.now(timezone.utc) + timedelta(days=30),
        rules_of_engagement="فحص قراءة فقط، معدل منخفض، لا استغلال.",
    )
    db.add(project)
    db.flush()
    assets = [
        Asset(project_id=project.id, name="Nmap public test host", asset_type="domain",
              value="scanme.nmap.org", environment="test", criticality="low", authorized=True,
              authorization_ref="PUBLIC-TEST-NMAP", owner="Nmap Project"),
        Asset(project_id=project.id, name="IANA example domain", asset_type="domain",
              value="example.com", environment="test", criticality="low", authorized=True,
              authorization_ref="PUBLIC-TEST-IANA", owner="IANA"),
        Asset(project_id=project.id, name="HTTP test service", asset_type="domain",
              value="httpbin.org", environment="test", criticality="low", authorized=True,
              authorization_ref="PUBLIC-TEST-HTTPBIN", owner="httpbin"),
    ]
    db.add_all(assets)
    db.commit()


def bootstrap() -> None:
    init_db()
    db = SessionLocal()
    try:
        added = seed_vuln_intel(db)
        generated = ensure_admin(db)
        if settings.demo_mode:
            seed_demo(db)
        if generated:
            print(f"[bootstrap] admin password generated → {settings.data_dir}/initial_admin.txt")
        print(f"[bootstrap] vuln intel seeded: +{added}")
    finally:
        db.close()


if __name__ == "__main__":
    bootstrap()
