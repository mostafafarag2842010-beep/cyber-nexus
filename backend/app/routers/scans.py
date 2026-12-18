"""Scan orchestration + findings management."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import record
from ..database import get_db
from ..models import AndroidDevice, Finding, Project, ScanJob
from ..runner import MODULES, submit
from ..schemas import FindingOut, FindingUpdate, ScanJobOut, ScanRequest
from ..scope import ScopeViolation, evaluate as scope_evaluate, enforce as enforce_scope
from ..security import CurrentUser, require_min_role
from ..settings import settings
from .common import ensure_project_access, ensure_project_write, paginate, project_or_404

router = APIRouter(tags=["scans"])
TEXT_MODULES = {"firewall", "connections", "wifi", "android_logs"}
FILE_MODULES = {"android_apk", "forensics_file", "malware_sample"}


def _validate_file_path(raw: str) -> str:
    """Only files that this platform stored for the user may be analysed."""
    if not raw:
        raise HTTPException(400, "مسارات الملفات مطلوبة")
    path = Path(raw).resolve()
    data_root = Path(settings.data_dir).resolve()
    if not str(path).startswith(str(data_root)) or not path.exists():
        raise HTTPException(400, "مسار الملف غير صالح — ارفع الملف عبر نقطة الرفع أولاً")
    return str(path)


def _scope_or_deny(db: Session, request: Request, user, project_id: str, target: str) -> dict[str, Any]:
    decision = scope_evaluate(db, project_id, target)
    if not decision.allowed:
        record(db, action="scan.scope_denied", request=request, user=user, outcome="denied",
               resource_type="project", resource_id=project_id,
               detail={"target": target, "reason": decision.reason})
        raise HTTPException(403, f"خارج النطاق المصرّح به: {decision.reason}")
    return decision.snapshot or {}


@router.get("/modules")
def list_modules():
    return [{"key": k, "label": v, "kind": "text" if k in TEXT_MODULES else "file" if k in FILE_MODULES else "network"}
            for k, v in MODULES.items()]


@router.post("/scans", response_model=ScanJobOut, status_code=202)
def create_scan(payload: ScanRequest, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_min_role("pentester"))):
    project = ensure_project_write(db, user, payload.project_id)
    if payload.module not in MODULES:
        raise HTTPException(400, "وحدة غير مدعومة")

    params = dict(payload.params or {})
    target = (payload.target or "").strip()
    snapshot: dict[str, Any] = {}

    if payload.module in TEXT_MODULES:
        key = {"firewall": "ruleset", "connections": "table", "wifi": "survey", "android_logs": "logcat"}[payload.module]
        if not params.get(key):
            raise HTTPException(400, f"أرسل محتوى التحليل في params.{key}")
        target = target or {
            "firewall": "firewall-ruleset",
            "connections": "socket-table",
            "wifi": "wifi-survey",
            "android_logs": "android-logcat",
        }[payload.module]
        if len(str(params[key])) > 2_000_000:
            raise HTTPException(413, "المحتوى المرسل كبير جداً")
        snapshot = {"mode": "artefact-analysis", "project_status": project.status}
    elif payload.module in FILE_MODULES:
        params["path"] = _validate_file_path(params.get("path", ""))
        target = target or Path(params["path"]).name
        snapshot = {"mode": "artefact-analysis", "project_status": project.status}
    elif payload.module == "android_device":
        serial = (params.get("serial") or target).strip()
        device = db.scalar(select(AndroidDevice).where(AndroidDevice.serial == serial))
        if not device or not device.authorized:
            raise HTTPException(403, "الجهاز غير مسجّل كمصرّح به. أضفه من وحدة Android أولاً")
        params["serial"] = serial
        target = serial
        snapshot = {"mode": "device-assessment", "device_id": device.id, "authorized": True}
    else:
        if not target:
            raise HTTPException(400, "الهدف مطلوب")
        snapshot = _scope_or_deny(db, request, user, payload.project_id, target)

    asset_id = payload.asset_id
    if asset_id:
        asset = next((a for a in project.assets if a.id == asset_id), None)
        if not asset:
            raise HTTPException(400, "الأصل لا ينتمي إلى هذا المشروع")

    job = ScanJob(
        project_id=payload.project_id,
        asset_id=asset_id,
        module=payload.module,
        target=target[:500],
        status="queued",
        params=params,
        scope_snapshot=snapshot,
        created_by=user.id,
        engine="native",
    )
    db.add(job)
    db.commit()
    record(db, action=f"scan.{payload.module}.start", request=request, user=user, resource_type="scan_job",
           resource_id=job.id, detail={"target": target[:200], "scope": snapshot})
    submit(job.id)
    return job


@router.get("/scans")
def list_scans(db: Session = Depends(get_db), user: CurrentUser = None,
               project_id: str | None = None, status: str | None = None, module: str | None = None,
               page: int = Query(1, ge=1), size: int = Query(30, ge=1, le=200)):
    query = select(ScanJob).order_by(desc(ScanJob.created_at))
    if project_id:
        ensure_project_access(db, user, project_id)
        query = query.where(ScanJob.project_id == project_id)
    elif user.role not in ("admin", "manager", "analyst"):
        from ..models import ProjectMember

        ids = select(ProjectMember.project_id).where(ProjectMember.user_id == user.id)
        query = query.where(ScanJob.project_id.in_(ids))
    if status:
        query = query.where(ScanJob.status == status)
    if module:
        query = query.where(ScanJob.module == module)
    result = paginate(query, page, size, db, ScanJob)
    result["items"] = [ScanJobOut.model_validate(j) for j in result["items"]]
    return result


@router.get("/scans/{job_id}", response_model=ScanJobOut)
def get_scan(job_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    job = db.get(ScanJob, job_id)
    if not job:
        raise HTTPException(404, "المهمة غير موجودة")
    ensure_project_access(db, user, job.project_id)
    return job


@router.post("/scans/{job_id}/cancel")
def cancel_scan(job_id: str, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_min_role("pentester"))):
    job = db.get(ScanJob, job_id)
    if not job:
        raise HTTPException(404, "المهمة غير موجودة")
    ensure_project_access(db, user, job.project_id)
    if job.status in ("completed", "failed"):
        raise HTTPException(409, "المهمة منتهية بالفعل")
    job.status = "cancelled"
    job.finished_at = datetime.now(timezone.utc)
    db.add(job)
    db.commit()
    record(db, action="scan.cancel", request=request, user=user, resource_type="scan_job", resource_id=job.id)
    return {"ok": True}


@router.get("/scans/{job_id}/findings")
def scan_findings(job_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    job = db.get(ScanJob, job_id)
    if not job:
        raise HTTPException(404, "المهمة غير موجودة")
    ensure_project_access(db, user, job.project_id)
    rows = db.scalars(select(Finding).where(Finding.scan_job_id == job_id)).all()
    return [FindingOut.model_validate(f) for f in rows]


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
@router.get("/findings")
def list_findings(db: Session = Depends(get_db), user: CurrentUser = None,
                  project_id: str | None = None, severity: str | None = None,
                  status: str | None = None, module: str | None = None, q: str | None = None,
                  page: int = Query(1, ge=1), size: int = Query(30, ge=1, le=200)):
    query = select(Finding).order_by(desc(Finding.created_at))
    if project_id:
        ensure_project_access(db, user, project_id)
        query = query.where(Finding.project_id == project_id)
    elif user.role not in ("admin", "manager", "analyst"):
        from ..models import ProjectMember

        ids = select(ProjectMember.project_id).where(ProjectMember.user_id == user.id)
        query = query.where(Finding.project_id.in_(ids))
    if severity:
        query = query.where(Finding.severity == severity)
    if status:
        query = query.where(Finding.status == status)
    if module:
        query = query.where(Finding.module == module)
    if q:
        like = f"%{q}%"
        query = query.where(Finding.title.ilike(like) | Finding.description.ilike(like) | Finding.cve_id.ilike(like))
    result = paginate(query, page, size, db, Finding)
    result["items"] = [FindingOut.model_validate(f) for f in result["items"]]
    return result


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "النتيجة غير موجودة")
    ensure_project_access(db, user, finding.project_id)
    return finding


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(finding_id: str, payload: FindingUpdate, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_min_role("pentester"))):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "النتيجة غير موجودة")
    ensure_project_write(db, user, finding.project_id)
    before = finding.status
    for key, value in payload.model_dump(exclude_none=True).items():
        setattr(finding, key, value)
    db.add(finding)
    db.commit()
    record(db, action="finding.update", request=request, user=user, resource_type="finding", resource_id=finding.id,
           detail={"from": before, "to": finding.status, "assignee": finding.assignee})
    return finding


@router.post("/findings/{finding_id}/retest", response_model=ScanJobOut, status_code=202)
def retest_finding(finding_id: str, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_min_role("pentester"))):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "النتيجة غير موجودة")
    project = ensure_project_write(db, user, finding.project_id)
    if not finding.scan_job_id:
        raise HTTPException(409, "لا توجد مهمة أصلية لإعادة تشغيلها")
    original = db.get(ScanJob, finding.scan_job_id)
    if not original:
        raise HTTPException(409, "المهمة الأصلية غير متاحة")

    params = dict(original.params or {})
    job = ScanJob(
        project_id=finding.project_id,
        asset_id=finding.asset_id,
        module=original.module,
        target=original.target,
        status="queued",
        params=params,
        scope_snapshot={**(original.scope_snapshot or {}), "retest": True, "retest_of": finding.id},
        created_by=user.id,
    )
    db.add(job)
    finding.status = "retest"
    finding.retest_of = finding.id
    db.add(finding)
    db.commit()
    record(db, action="finding.retest", request=request, user=user, resource_type="finding", resource_id=finding.id,
           detail={"job": job.id})
    submit(job.id)
    return job


@router.get("/findings/summary")
def findings_summary(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    project = ensure_project_access(db, user, project_id)
    rows = db.scalars(select(Finding).where(Finding.project_id == project_id)).all()
    by_sev = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    by_status: dict[str, int] = {}
    by_module: dict[str, int] = {}
    for f in rows:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_status[f.status] = by_status.get(f.status, 0) + 1
        by_module[f.module] = by_module.get(f.module, 0) + 1
    return {"project": project.code, "total": len(rows), "by_severity": by_sev,
            "by_status": by_status, "by_module": by_module}
