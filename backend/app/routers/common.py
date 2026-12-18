"""Shared router helpers: access checks, pagination, upload storage."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Project, ProjectMember, User
from ..settings import settings

SAFE_NAME = re.compile(r"[^A-Za-z0-9._\u0600-\u06FF-]")


def sanitize_filename(name: str) -> str:
    base = Path(name).name
    cleaned = SAFE_NAME.sub("_", base).strip("._") or "upload.bin"
    return cleaned[:180]


def upload_dir(*parts: str) -> Path:
    path = Path(settings.data_dir) / "uploads"
    for part in parts:
        path = path / SAFE_NAME.sub("_", str(part))
    path.mkdir(parents=True, exist_ok=True)
    return path


async def save_upload(file: UploadFile, *parts: str, max_mb: int | None = None) -> dict[str, Any]:
    max_bytes = (max_mb or settings.max_upload_mb) * 1024 * 1024
    dest_dir = upload_dir(*parts)
    name = sanitize_filename(file.filename or "upload.bin")
    stored = dest_dir / f"{uuid.uuid4().hex[:8]}-{name}"
    size = 0
    try:
        with open(stored, "wb") as fh:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(413, f"حجم الملف يتجاوز {max_mb or settings.max_upload_mb} ميجابايت")
                fh.write(chunk)
    except HTTPException:
        stored.unlink(missing_ok=True)
        raise
    finally:
        await file.close()
    if size == 0:
        stored.unlink(missing_ok=True)
        raise HTTPException(400, "الملف فارغ")
    return {"path": str(stored), "filename": name, "size": size}


def paginate(query, page: int, size: int, db: Session, model) -> dict[str, Any]:
    from sqlalchemy import func

    page = max(1, page)
    size = max(1, min(size, 200))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(query.offset((page - 1) * size).limit(size)).all()
    return {"items": rows, "total": total, "page": page, "size": size, "pages": max(1, (total + size - 1) // size)}


def project_or_404(db: Session, project_id: str) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(404, "المشروع غير موجود")
    return project


def ensure_project_access(db: Session, user: User, project_id: str) -> Project:
    project = project_or_404(db, project_id)
    if user.role in ("admin", "manager", "analyst"):
        return project
    member = db.scalar(
        select(ProjectMember).where(ProjectMember.project_id == project_id, ProjectMember.user_id == user.id)
    )
    if not member:
        raise HTTPException(403, "لا تملك صلاحية الوصول إلى هذا المشروع")
    return project


def ensure_project_write(db: Session, user: User, project_id: str) -> Project:
    project = ensure_project_access(db, user, project_id)
    if user.role == "client_viewer":
        raise HTTPException(403, "حساب المشاهدة لا يملك صلاحية التعديل")
    if project.status not in ("approved", "active"):
        raise HTTPException(409, "المشروع غير معتمد؛ لا يمكن تنفيذ عمليات فحص")
    return project


def now() -> datetime:
    return datetime.now(timezone.utc)


def severity_counts(rows) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for row in rows:
        if row.severity in counts:
            counts[row.severity] += 1
    return counts
