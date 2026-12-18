"""Android device inventory + APK assessment endpoints."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import record
from ..database import get_db
from ..engines import android as android_engine
from ..models import AndroidDevice, ScanJob
from ..runner import submit
from ..schemas import DeviceOut, ScanJobOut
from ..security import CurrentUser, require_min_role
from .common import ensure_project_access, ensure_project_write, save_upload

router = APIRouter(prefix="/android", tags=["android"])


@router.get("/devices")
def list_devices(db: Session = Depends(get_db), user: CurrentUser = None,
                 project_id: str | None = None, refresh: bool = False):
    if project_id:
        ensure_project_access(db, user, project_id)

    if refresh:
        for found in android_engine.list_devices():
            device = db.scalar(select(AndroidDevice).where(AndroidDevice.serial == found["serial"]))
            if not device:
                device = AndroidDevice(
                    serial=found["serial"], model=found["model"], authorized=found["authorized"],
                    project_id=project_id, status="authorized" if found["authorized"] else "unauthorized",
                )
            device.model = found["model"] or device.model
            device.status = "authorized" if found["authorized"] else "unauthorized"
            device.last_seen_at = datetime.now(timezone.utc)
            db.add(device)
        db.commit()

    query = select(AndroidDevice).order_by(desc(AndroidDevice.last_seen_at))
    if project_id:
        query = query.where((AndroidDevice.project_id == project_id) | (AndroidDevice.project_id.is_(None)))
    rows = db.scalars(query).all()
    return {
        "items": [DeviceOut.model_validate(d) for d in rows],
        "adb_available": android_engine.adb_path() is not None,
        "hint": None if android_engine.adb_path() else "adb غير مثبت على هذا الخادم — يمكنك تحليل APK أو ربط جهاز عبر adb في بيئتك.",
    }


@router.post("/devices/register", response_model=DeviceOut, status_code=201)
def register_device(payload: dict[str, Any], request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_min_role("pentester"))):
    serial = (payload.get("serial") or "").strip()
    if not serial:
        raise HTTPException(400, "الرقم التسلسلي مطلوب")
    project_id = payload.get("project_id")
    if not project_id:
        raise HTTPException(400, "project_id مطلوب لربط الجهاز بمشروع")
    ensure_project_write(db, user, project_id)
    if not payload.get("authorized"):
        raise HTTPException(400, "يجب تأكيد التفويض الصريح لفحص الجهاز (authorized=true)")

    device = db.scalar(select(AndroidDevice).where(AndroidDevice.serial == serial))
    if not device:
        device = AndroidDevice(serial=serial)
    device.project_id = project_id
    device.model = payload.get("model", device.model or "")
    device.authorized = True
    device.status = "authorized"
    device.last_seen_at = datetime.now(timezone.utc)
    db.add(device)
    db.commit()
    record(db, action="android.device_register", request=request, user=user, resource_type="android_device",
           resource_id=device.id, detail={"serial": serial, "project": project_id})
    return device


@router.post("/devices/{serial}/assess", response_model=ScanJobOut, status_code=202)
def assess_device(serial: str, payload: dict[str, Any], request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_min_role("pentester"))):
    device = db.scalar(select(AndroidDevice).where(AndroidDevice.serial == serial))
    if not device:
        raise HTTPException(404, "الجهاز غير مسجّل")
    if not device.authorized:
        raise HTTPException(403, "الجهاز غير مصرّح بفحصه")
    project_id = payload.get("project_id") or device.project_id
    ensure_project_write(db, user, project_id)
    job = ScanJob(
        project_id=project_id, module="android_device", target=serial, status="queued",
        params={"serial": serial}, scope_snapshot={"mode": "device-assessment", "device_id": device.id},
        created_by=user.id,
    )
    db.add(job)
    db.commit()
    record(db, action="android.device_assess", request=request, user=user, resource_type="scan_job", resource_id=job.id)
    submit(job.id)
    return job


@router.post("/apk", status_code=202)
async def upload_apk(request: Request, file: UploadFile = File(...), project_id: str = Form(...),
                     db: Session = Depends(get_db), user: User = Depends(require_min_role("pentester"))):
    ensure_project_write(db, user, project_id)
    if not (file.filename or "").lower().endswith(".apk"):
        raise HTTPException(400, "الملف يجب أن يكون بصيغة .apk")
    stored = await save_upload(file, project_id, "apk")
    job = ScanJob(
        project_id=project_id, module="android_apk", target=stored["filename"], status="queued",
        params={"path": stored["path"]}, created_by=user.id,
        scope_snapshot={"mode": "artefact-analysis", "artifact": "apk"},
    )
    db.add(job)
    db.commit()
    record(db, action="android.apk_upload", request=request, user=user, resource_type="scan_job", resource_id=job.id,
           detail={"filename": stored["filename"], "size": stored["size"]})
    submit(job.id)
    return {"job_id": job.id, "filename": stored["filename"], "size": stored["size"], "status": job.status}


@router.get("/apk")
def list_apk_jobs(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    ensure_project_access(db, user, project_id)
    jobs = db.scalars(
        select(ScanJob).where(ScanJob.project_id == project_id, ScanJob.module == "android_apk")
        .order_by(desc(ScanJob.created_at)).limit(50)
    ).all()
    items = []
    for job in jobs:
        result = job.result or {}
        items.append({
            "job_id": job.id, "filename": job.target, "status": job.status, "progress": job.progress,
            "package_name": result.get("package_name", ""), "version_name": result.get("version_name", ""),
            "risk_score": result.get("risk_score", 0), "findings": job.findings_count,
            "sha256": result.get("sha256", ""), "created_at": job.created_at,
            "dangerous_permissions": len(result.get("dangerous_permissions", [])),
            "exported_components": len(result.get("exported_components", [])),
        })
    return {"items": items}
