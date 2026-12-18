"""Synthetic test data, report generation and vulnerability intelligence."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import record
from ..database import get_db
from ..engines import fakedata, vuln as vuln_engine
from ..models import Report, TestDataset, VulnIntel
from ..reporting import generator
from ..schemas import DatasetRequest, ReportRequest
from ..security import CurrentUser, require_min_role
from ..settings import settings
from .common import ensure_project_access, ensure_project_write

router = APIRouter(tags=["tooling"])


# --------------------------------------------------------------------------- #
# Synthetic test data
# --------------------------------------------------------------------------- #
@router.post("/tools/test-data", status_code=201)
def create_dataset(payload: DatasetRequest, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_min_role("analyst"))):
    if payload.project_id:
        ensure_project_write(db, user, payload.project_id)
    rows = fakedata.generate(payload.dataset, payload.count, payload.seed, payload.locale)
    out_dir = Path(settings.data_dir) / "datasets"
    out_dir.mkdir(parents=True, exist_ok=True)

    dataset = TestDataset(
        project_id=payload.project_id, name=payload.name, record_count=len(rows), status="completed",
        spec={"dataset": payload.dataset, "seed": payload.seed, "locale": payload.locale, "formats": payload.formats},
        created_by=user.username,
    )
    db.add(dataset)
    db.flush()

    files: dict[str, str] = {}
    for fmt in payload.formats:
        if fmt == "json":
            path = out_dir / f"{dataset.id}.json"
            path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        elif fmt == "csv":
            path = out_dir / f"{dataset.id}.csv"
            path.write_text(fakedata.to_csv(rows), encoding="utf-8-sig")
        elif fmt == "sql":
            path = out_dir / f"{dataset.id}.sql"
            path.write_text(fakedata.to_sql(rows, payload.dataset), encoding="utf-8")
        else:
            continue
        files[fmt] = str(path)
    dataset.spec = {**dataset.spec, "files": files}
    db.add(dataset)
    db.commit()
    record(db, action="testdata.generate", request=request, user=user, resource_type="dataset", resource_id=dataset.id,
           detail={"dataset": payload.dataset, "count": len(rows), "formats": list(files)})
    return {
        "id": dataset.id,
        "records": len(rows),
        "summary": fakedata.summarize(rows),
        "sample": rows[:5],
        "downloads": {fmt: f"{settings.api_prefix}/tools/test-data/{dataset.id}/download?fmt={fmt}" for fmt in files},
        "notice": "بيانات اصطناعية بالكامل — نطاقات ونطاقات هاتفية محجوزة رسمياً للاختبار.",
    }


@router.get("/tools/test-data")
def list_datasets(db: Session = Depends(get_db), user: CurrentUser = None, project_id: str | None = None):
    query = select(TestDataset).order_by(desc(TestDataset.created_at)).limit(100)
    if project_id:
        ensure_project_access(db, user, project_id)
        query = query.where(TestDataset.project_id == project_id)
    rows = db.scalars(query).all()
    return {"items": [{"id": d.id, "name": d.name, "records": d.record_count, "spec": d.spec,
                       "created_by": d.created_by, "created_at": d.created_at} for d in rows]}


@router.get("/tools/test-data/{dataset_id}/download")
def download_dataset(dataset_id: str, request: Request, fmt: str = Query("json"),
                     db: Session = Depends(get_db), user: User = Depends(require_min_role("analyst"))):
    dataset = db.get(TestDataset, dataset_id)
    if not dataset:
        raise HTTPException(404, "مجموعة البيانات غير موجودة")
    path = (dataset.spec or {}).get("files", {}).get(fmt)
    if not path or not Path(path).exists():
        raise HTTPException(404, f"الصيغة {fmt} غير متوفرة لهذه المجموعة")
    record(db, action="testdata.download", request=request, user=user, resource_type="dataset", resource_id=dataset.id,
           detail={"format": fmt})
    media = {"json": "application/json", "csv": "text/csv", "sql": "application/sql"}.get(fmt, "application/octet-stream")
    return FileResponse(path, filename=f"{dataset.name}-{dataset.id[:8]}.{fmt}", media_type=media)


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
@router.post("/reports", status_code=201)
def create_report(payload: ReportRequest, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_min_role("analyst"))):
    ensure_project_write(db, user, payload.project_id)
    result = generator.generate(db, payload.project_id, payload.title, payload.report_type, payload.formats)
    report = Report(
        project_id=payload.project_id,
        title=payload.title,
        report_type=payload.report_type,
        formats=list(result["files"].keys()),
        path=result["files"].get("pdf") or result["files"].get("html") or "",
        generated_by=user.username,
        summary=result["summary"],
    )
    db.add(report)
    db.commit()
    record(db, action="report.generate", request=request, user=user, resource_type="report", resource_id=report.id,
           detail={"formats": list(result["files"]), "summary": result["summary"]})
    return {
        "id": report.id,
        "formats": list(result["files"].keys()),
        "summary": result["summary"],
        "downloads": {
            fmt: f"{settings.api_prefix}/reports/{report.id}/download/{fmt}" for fmt in result["files"]
        },
        "pdf_engine": "wkhtmltopdf",
    }


@router.get("/reports")
def list_reports(db: Session = Depends(get_db), user: CurrentUser = None, project_id: str | None = None):
    query = select(Report).order_by(desc(Report.created_at)).limit(80)
    if project_id:
        ensure_project_access(db, user, project_id)
        query = query.where(Report.project_id == project_id)
    rows = db.scalars(query).all()
    return {"items": [{"id": r.id, "title": r.title, "type": r.report_type, "formats": r.formats,
                       "summary": r.summary, "generated_by": r.generated_by, "created_at": r.created_at} for r in rows]}


@router.get("/reports/{report_id}/download/{fmt}")
def download_report(report_id: str, fmt: str, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_min_role("analyst"))):
    report = db.get(Report, report_id)
    if not report:
        raise HTTPException(404, "التقرير غير موجود")
    ensure_project_access(db, user, report.project_id)
    base = Path(settings.data_dir) / "reports"
    # reports are stored by generation timestamp; resolve by the report row's path
    if fmt == "pdf" and report.path.endswith(".pdf") and Path(report.path).exists():
        path = Path(report.path)
    else:
        candidates = sorted(base.glob(f"*.{fmt}"), key=lambda p: p.stat().st_mtime, reverse=True)
        path = next((c for c in candidates if report.title and c.stat().st_mtime >= report.created_at.timestamp() - 5), None)
    if not path or not path.exists():
        raise HTTPException(404, f"الملف بصيغة {fmt} غير متاح لهذا التقرير")
    record(db, action="report.download", request=request, user=user, resource_type="report", resource_id=report.id,
           detail={"format": fmt})
    media = {"pdf": "application/pdf", "html": "text/html", "csv": "text/csv", "json": "application/json"}
    return FileResponse(str(path), filename=f"{report.id[:8]}-report.{fmt}", media_type=media.get(fmt, "application/octet-stream"))


# --------------------------------------------------------------------------- #
# Vulnerability intelligence
# --------------------------------------------------------------------------- #
@router.get("/vuln-intel")
def search_intel(q: str | None = None, severity: str | None = None, limit: int = Query(50, le=200),
                 db: Session = Depends(get_db), user: CurrentUser = None):
    query = select(VulnIntel).order_by(desc(VulnIntel.cvss_score)).limit(limit)
    if q:
        like = f"%{q}%"
        query = query.where(VulnIntel.cve_id.ilike(like) | VulnIntel.title.ilike(like) | VulnIntel.description.ilike(like))
    if severity:
        query = query.where(VulnIntel.severity == severity)
    rows = db.scalars(query).all()
    return {
        "total": len(rows),
        "items": [
            {"cve_id": v.cve_id, "title": v.title, "severity": v.severity, "cvss_score": v.cvss_score,
             "cvss_vector": v.cvss_vector, "cwe_id": v.cwe_id, "affected": v.affected,
             "description": v.description, "references": v.references}
            for v in rows
        ],
    }


@router.get("/vuln-intel/{cve_id}")
async def get_intel(cve_id: str, live: bool = False, db: Session = Depends(get_db), user: CurrentUser = None):
    cve_id = cve_id.upper()
    record_row = db.scalar(select(VulnIntel).where(VulnIntel.cve_id == cve_id))
    payload = None
    if record_row:
        payload = {
            "cve_id": record_row.cve_id, "title": record_row.title, "description": record_row.description,
            "severity": record_row.severity, "cvss_score": record_row.cvss_score,
            "cvss_vector": record_row.cvss_vector, "cwe_id": record_row.cwe_id,
            "affected": record_row.affected, "references": record_row.references, "source": record_row.source,
        }
    if live:
        fetched = await vuln_engine.nvd_fetch(cve_id)
        if fetched:
            payload = {**(payload or {}), **fetched, "source": "nvd"}
            if not record_row:
                db.add(VulnIntel(
                    cve_id=fetched["cve_id"], title=fetched["title"][:390], description=fetched["description"],
                    cvss_score=fetched["cvss_score"], cvss_vector=fetched["cvss_vector"],
                    severity=fetched["severity"], references=fetched["references"], source="nvd",
                ))
                db.commit()
    if not payload:
        raise HTTPException(404, "لم يتم العثور على CVE في القاعدة المحلية؛ جرّب live=true للاستعلام من NVD")
    return payload
