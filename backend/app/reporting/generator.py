"""Report generation: HTML (Jinja2) rendered to PDF/HTML/CSV/JSON."""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, Client, Finding, Project
from ..settings import settings

TEMPLATE_DIR = Path(__file__).parent / "templates"
env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=select_autoescape(["html"]))
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_LABEL = {"critical": "حرج", "high": "عالي", "medium": "متوسط", "low": "منخفض", "info": "معلومة"}


def _output_dir() -> Path:
    path = Path(settings.data_dir) / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def gather(db: Session, project_id: str) -> dict[str, Any]:
    project = db.get(Project, project_id)
    if not project:
        raise ValueError("المشروع غير موجود")
    client = db.get(Client, project.client_id)
    assets = db.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    findings = db.scalars(select(Finding).where(Finding.project_id == project_id)).all()
    by_sev = {k: 0 for k in SEV_ORDER}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    ordered = sorted(findings, key=lambda f: (SEV_ORDER.get(f.severity, 5), -f.cvss_score, f.title))
    open_findings = [f for f in ordered if f.status not in ("fixed", "closed", "false_positive")]
    risk = 0.0
    if findings:
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1.5, "info": 0}
        risk = min(100.0, sum(weights.get(f.severity, 0) for f in findings) / max(1, len(assets)) * 2)
    return {
        "project": project,
        "client": client,
        "assets": assets,
        "findings": ordered,
        "open_findings": open_findings,
        "counts": by_sev,
        "total": len(findings),
        "risk_score": round(risk, 1),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "severity_label": SEV_LABEL,
    }


def render_html(db: Session, project_id: str, title: str, report_type: str = "technical") -> str:
    data = gather(db, project_id)
    template = env.get_template("report.html")
    return template.render(
        **data,
        title=title,
        report_type=report_type,
        company="CYBER NEXUS ENTERPRISE",
        version=settings.version,
    )


def _pdf_from_html(html_path: Path, pdf_path: Path) -> bool:
    if shutil.which("wkhtmltopdf"):
        cmd = [
            "wkhtmltopdf", "--enable-local-file-access", "--quiet",
            "--margin-top", "12mm", "--margin-bottom", "12mm",
            "--margin-left", "10mm", "--margin-right", "10mm",
            str(html_path), str(pdf_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, timeout=180, check=False)
        if pdf_path.exists() and pdf_path.stat().st_size > 1000:
            return True
        _ = proc.stderr
    return False


def generate(db: Session, project_id: str, title: str, report_type: str, formats: list[str]) -> dict[str, Any]:
    html = render_html(db, project_id, title, report_type)
    base = f"report-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    out_dir = _output_dir()
    html_path = out_dir / f"{base}.html"
    html_path.write_text(html, encoding="utf-8")

    produced: dict[str, str] = {"html": str(html_path)}
    formats = [f.lower() for f in formats] or ["pdf"]
    if "pdf" in formats:
        pdf_path = out_dir / f"{base}.pdf"
        if _pdf_from_html(html_path, pdf_path):
            produced["pdf"] = str(pdf_path)

    data = gather(db, project_id)
    if "json" in formats:
        json_path = out_dir / f"{base}.json"
        json_path.write_text(
            json.dumps(
                {
                    "report": {"title": title, "type": report_type, "generated_at": data["generated_at"]},
                    "client": {"name": data["client"].name if data["client"] else "", "code": data["client"].code if data["client"] else ""},
                    "project": {"name": data["project"].name, "code": data["project"].code, "status": data["project"].status},
                    "assets": [
                        {"name": a.name, "type": a.asset_type, "value": a.value, "criticality": a.criticality}
                        for a in data["assets"]
                    ],
                    "summary": {"total": data["total"], "by_severity": data["counts"], "risk_score": data["risk_score"]},
                    "findings": [
                        {
                            "id": f.id, "title": f.title, "severity": f.severity, "cvss": f.cvss_score,
                            "cve": f.cve_id, "cwe": f.cwe_id, "category": f.category, "status": f.status,
                            "description": f.description, "evidence": f.evidence, "recommendation": f.recommendation,
                        }
                        for f in data["findings"]
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        produced["json"] = str(json_path)

    if "csv" in formats:
        csv_path = out_dir / f"{base}.csv"
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id", "title", "severity", "cvss", "cve", "cwe", "category", "status", "asset", "description", "recommendation"])
        for f in data["findings"]:
            asset = next((a for a in data["assets"] if a.id == f.asset_id), None)
            writer.writerow([f.id, f.title, f.severity, f.cvss_score, f.cve_id, f.cwe_id, f.category, f.status,
                             asset.value if asset else "", f.description, f.recommendation])
        csv_path.write_text(buf.getvalue(), encoding="utf-8-sig")
        produced["csv"] = str(csv_path)

    return {
        "base": base,
        "files": produced,
        "summary": {"total": data["total"], "by_severity": data["counts"], "risk_score": data["risk_score"]},
    }
