"""Digital forensics cases, evidence chain-of-custody, and malware analysis."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import record
from ..database import get_db
from ..engines import forensics as forensics_engine
from ..models import Case, Evidence, MalwareSample, ScanJob
from ..runner import submit
from ..schemas import CaseCreate, CaseOut, EvidenceOut, ScanJobOut
from ..security import CurrentUser, require_min_role
from .common import ensure_project_access, ensure_project_write, save_upload

router = APIRouter(tags=["dfir"])


def _case_number(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    count = len(db.scalars(select(Case.id)).all())
    return f"CNX-{year}-{count + 1:04d}"


@router.get("/cases")
def list_cases(db: Session = Depends(get_db), user: CurrentUser = None, project_id: str | None = None):
    query = select(Case).order_by(desc(Case.created_at))
    if project_id:
        ensure_project_access(db, user, project_id)
        query = query.where(Case.project_id == project_id)
    rows = db.scalars(query.limit(100)).all()
    return {"items": [CaseOut.model_validate(c) for c in rows]}


@router.post("/cases", response_model=CaseOut, status_code=201)
def create_case(payload: CaseCreate, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_min_role("analyst"))):
    if payload.project_id:
        ensure_project_write(db, user, payload.project_id)
    case = Case(
        project_id=payload.project_id, case_number=_case_number(db), title=payload.title,
        description=payload.description, analyst=user.full_name or user.username,
        timeline=[{"at": datetime.now(timezone.utc).isoformat(), "event": "case_created", "actor": user.username}],
    )
    db.add(case)
    db.commit()
    record(db, action="case.create", request=request, user=user, resource_type="case", resource_id=case.id)
    return case


@router.get("/cases/{case_id}", response_model=CaseOut)
def get_case(case_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "القضية غير موجودة")
    if case.project_id:
        ensure_project_access(db, user, case.project_id)
    return case


@router.post("/cases/{case_id}/evidence", status_code=201)
async def upload_evidence(request: Request, case_id: str, file: UploadFile = File(...),
                          notes: str = Form(""), db: Session = Depends(get_db),
                          user: User = Depends(require_min_role("analyst"))):
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "القضية غير موجودة")
    if case.project_id:
        ensure_project_write(db, user, case.project_id)

    stored = await save_upload(file, case_id, "evidence")
    analysis = forensics_engine.analyze_file(stored["path"])
    evidence = Evidence(
        case_id=case.id,
        filename=stored["filename"],
        stored_path=stored["path"],
        size=stored["size"],
        mime=analysis["mime"],
        file_type=analysis["file_type"],
        md5=analysis["hashes"]["md5"],
        sha1=analysis["hashes"]["sha1"],
        sha256=analysis["hashes"]["sha256"],
        entropy=analysis["entropy"],
        metadata_json={"metadata": analysis["metadata"], "urls": analysis["urls"], "ips": analysis["ips"],
                       "timeline": analysis["timeline"]},
        acquired_by=user.username,
        custody=[forensics_engine.custody_event("acquired", user.username, notes or "تم الاستلام والتحليل الأولي")],
    )
    db.add(evidence)
    case.timeline = (case.timeline or []) + [
        {"at": datetime.now(timezone.utc).isoformat(), "event": "evidence_added",
         "actor": user.username, "detail": stored["filename"], "sha256": analysis["hashes"]["sha256"]}
    ]
    db.add(case)
    db.commit()
    record(db, action="evidence.upload", request=request, user=user, resource_type="evidence", resource_id=evidence.id,
           detail={"case": case.case_number, "sha256": evidence.sha256, "size": evidence.size})
    return {
        "evidence": EvidenceOut.model_validate(evidence),
        "analysis": {k: analysis[k] for k in ("file_type", "entropy", "hashes", "timeline", "urls", "ips")},
        "findings": analysis["findings"],
    }


@router.get("/cases/{case_id}/evidence")
def list_evidence(case_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "القضية غير موجودة")
    if case.project_id:
        ensure_project_access(db, user, case.project_id)
    rows = db.scalars(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.created_at.desc())).all()
    return {"items": [EvidenceOut.model_validate(e) for e in rows]}


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    ev = db.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "الدليل غير موجود")
    return EvidenceOut.model_validate(ev)


@router.get("/evidence/{evidence_id}/download")
def download_evidence(evidence_id: str, request: Request, db: Session = Depends(get_db),
                      user: User = Depends(require_min_role("analyst"))):
    ev = db.get(Evidence, evidence_id)
    if not ev or not Path(ev.stored_path).exists():
        raise HTTPException(404, "الدليل غير موجود")
    record(db, action="evidence.download", request=request, user=user, resource_type="evidence", resource_id=ev.id)
    return FileResponse(ev.stored_path, filename=ev.filename, media_type="application/octet-stream")


@router.post("/evidence/{evidence_id}/custody")
def add_custody(evidence_id: str, payload: dict[str, Any], request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_min_role("analyst"))):
    ev = db.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "الدليل غير موجود")
    action = str(payload.get("action", "reviewed"))[:60]
    note = str(payload.get("note", ""))[:500]
    ev.custody = (ev.custody or []) + [forensics_engine.custody_event(action, user.username, note)]
    db.add(ev)
    db.commit()
    record(db, action="evidence.custody", request=request, user=user, resource_type="evidence",
           resource_id=ev.id, detail={"action": action})
    return {"ok": True, "custody": ev.custody}


@router.get("/cases/{case_id}/timeline")
def case_timeline(case_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "القضية غير موجودة")
    events = list(case.timeline or [])
    for ev in db.scalars(select(Evidence).where(Evidence.case_id == case_id)).all():
        for item in (ev.metadata_json or {}).get("timeline", []):
            events.append({"at": item.get("timestamp"), "event": item.get("event"),
                           "actor": "forensics-engine", "detail": ev.filename})
    events.sort(key=lambda e: str(e.get("at") or ""))
    return {"case": case.case_number, "events": events}


# --------------------------------------------------------------------------- #
# Malware samples
# --------------------------------------------------------------------------- #
@router.post("/malware/samples", status_code=202)
async def upload_sample(request: Request, file: UploadFile = File(...), project_id: str = Form(...),
                        db: Session = Depends(get_db), user: User = Depends(require_min_role("analyst"))):
    ensure_project_write(db, user, project_id)
    stored = await save_upload(file, project_id, "malware", max_mb=64)
    job = ScanJob(
        project_id=project_id, module="malware_sample", target=stored["filename"], status="queued",
        params={"path": stored["path"]}, created_by=user.id,
        scope_snapshot={"mode": "artefact-analysis", "artifact": "malware-sample", "isolated": True},
    )
    db.add(job)
    db.commit()
    record(db, action="malware.upload", request=request, user=user, resource_type="scan_job", resource_id=job.id,
           detail={"filename": stored["filename"], "size": stored["size"]})
    submit(job.id)
    return {"job_id": job.id, "filename": stored["filename"], "size": stored["size"],
            "notice": "التحليل ثابت (Static) فقط — لا يُنفَّذ الملف إطلاقاً."}


@router.get("/malware/samples")
def list_samples(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    ensure_project_access(db, user, project_id)
    jobs = db.scalars(
        select(ScanJob).where(ScanJob.project_id == project_id, ScanJob.module == "malware_sample")
        .order_by(desc(ScanJob.created_at)).limit(60)
    ).all()
    return {
        "items": [
            {
                "job_id": j.id, "filename": j.target, "status": j.status, "progress": j.progress,
                "verdict": (j.result or {}).get("verdict", "unknown"),
                "score": (j.result or {}).get("threat_score", 0),
                "sha256": (j.result or {}).get("hashes", {}).get("sha256", ""),
                "iocs": (j.result or {}).get("iocs", {}),
                "findings": j.findings_count, "created_at": j.created_at,
            }
            for j in jobs
        ]
    }
