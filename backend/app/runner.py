"""Job execution layer.

Production: Celery worker (``celery -A app.worker worker``).
Lightweight/demo: in-process thread pool — same code path, same DB writes, so a
job behaves identically no matter which executor is active.
"""
from __future__ import annotations

import asyncio
import json
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit import record
from .database import SessionLocal
from .engines import android, forensics, malware, network, websec
from .engines.base import SEVERITY_WEIGHT
from .models import Alert, Finding, ScanJob
from .settings import settings

MODULES = {
    "network": "فحص الشبكة والمنافذ",
    "web": "فحص تطبيق ويب / API",
    "firewall": "تقييم إعدادات جدار الحماية",
    "connections": "تحليل الاتصالات المشبوهة",
    "wifi": "تقييم أمان Wi-Fi",
    "android_device": "تقييم جهاز Android",
    "android_apk": "تحليل APK",
    "android_logs": "تحليل سجلات أندرويد",
    "forensics_file": "تحليل جنائي لملف",
    "malware_sample": "تحليل برمجية خبيثة",
}

_pool = ThreadPoolExecutor(max_workers=max(1, settings.job_workers), thread_name_prefix="cnx-job")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _progress_writer(db: Session, job: ScanJob, last: list[int]):
    def callback(pct: int, message: str = "") -> None:
        if pct - last[0] < 5 and pct < 100:
            return
        last[0] = pct
        job.progress = max(0, min(100, pct))
        db.add(job)
        db.commit()

    return callback


async def _dispatch(job: ScanJob, params: dict[str, Any], progress: Callable[[int, str], None]) -> dict[str, Any]:
    module = job.module
    target = job.target

    if module == "network":
        return await network.scan_network(target, params, progress)
    if module == "web":
        return await websec.scan_web(target, params, progress)
    if module == "firewall":
        return network.assess_firewall(params.get("ruleset", ""))
    if module == "connections":
        return network.analyze_connections(params.get("table", ""))
    if module == "wifi":
        return network.assess_wifi(params.get("survey", ""))
    if module == "android_device":
        return android.device_posture(params.get("serial") or target)
    if module == "android_apk":
        return android.analyze_apk(params["path"], progress)
    if module == "android_logs":
        return android.analyze_logcat(params.get("logcat", ""))
    if module == "forensics_file":
        return forensics.analyze_file(params["path"], progress)
    if module == "malware_sample":
        return await malware.analyze_sample(params["path"], progress)
    raise RuntimeError(f"وحدة غير معروفة: {module}")


def _persist_findings(db: Session, job: ScanJob, payload: dict[str, Any]) -> int:
    created = 0
    for item in payload.get("findings", []):
        finding = Finding(
            project_id=job.project_id,
            asset_id=job.asset_id,
            scan_job_id=job.id,
            title=str(item.get("title", "Finding"))[:290],
            category=str(item.get("category", "general"))[:60],
            module=job.module,
            severity=item.get("severity", "info") if item.get("severity") in SEVERITY_WEIGHT else "info",
            cvss_score=float(item.get("cvss_score") or 0.0),
            cvss_vector=str(item.get("cvss_vector", ""))[:150],
            cve_id=str(item.get("cve_id", ""))[:30],
            cwe_id=str(item.get("cwe_id", ""))[:30],
            description=str(item.get("description", ""))[:8000],
            evidence=str(item.get("evidence", ""))[:8000],
            recommendation=str(item.get("recommendation", ""))[:4000],
            references=item.get("references", []) if isinstance(item.get("references"), list) else [],
            metadata_json=item.get("metadata", {}) if isinstance(item.get("metadata"), dict) else {},
        )
        db.add(finding)
        created += 1
        if finding.severity in ("critical", "high"):
            db.add(
                Alert(
                    severity=finding.severity,
                    title=finding.title[:240],
                    message=f"{finding.description[:400]}",
                    source=f"scan:{job.module}",
                    project_id=job.project_id,
                )
            )
    db.commit()
    return created


def run_job(job_id: str) -> dict[str, Any]:
    """Execute one ScanJob synchronously. Safe to call from Celery or a thread."""
    db = SessionLocal()
    try:
        job = db.get(ScanJob, job_id)
        if not job:
            return {"ok": False, "error": "job not found"}
        if job.status == "cancelled":
            return {"ok": False, "error": "cancelled"}

        job.status = "running"
        job.started_at = _now()
        job.progress = 1
        db.add(job)
        db.commit()

        progress = _progress_writer(db, job, [0])
        try:
            payload = asyncio.run(_dispatch(job, job.params or {}, progress))
            job.status = "completed"
            job.progress = 100
            job.result = _jsonable(payload)
            created = _persist_findings(db, job, payload)
            job.findings_count = created
            job.finished_at = _now()
            db.add(job)
            record(
                db,
                action=f"scan.{job.module}.completed",
                resource_type="scan_job",
                resource_id=job.id,
                detail={"target": job.target, "findings": created, "engine": payload.get("engine", "native")},
            )
            return {"ok": True, "job_id": job.id, "findings": created}
        except Exception as exc:  # noqa: BLE001 - job failures must be recorded, not crash the worker
            db.rollback()
            job = db.get(ScanJob, job_id)
            if job:
                job.status = "failed"
                job.error = f"{type(exc).__name__}: {exc}"[:1000]
                job.finished_at = _now()
                job.progress = 100
                db.add(job)
                db.commit()
                record(
                    db,
                    action=f"scan.{job.module}.failed",
                    resource_type="scan_job",
                    resource_id=job.id,
                    outcome="error",
                    detail={"error": job.error, "trace": traceback.format_exc()[-1500:]},
                )
            return {"ok": False, "error": str(exc)}
    finally:
        db.close()


def _jsonable(payload: Any) -> Any:
    try:
        return json.loads(json.dumps(payload, default=str))
    except (TypeError, ValueError):
        return {"raw": str(payload)[:10000]}


def submit(job_id: str) -> None:
    """Queue a job. Uses Celery when configured, otherwise the local pool."""
    if settings.celery_enabled:
        from .worker import execute_scan

        execute_scan.delay(job_id)
    else:
        _pool.submit(run_job, job_id)


def shutdown() -> None:
    _pool.shutdown(wait=False, cancel_futures=True)
