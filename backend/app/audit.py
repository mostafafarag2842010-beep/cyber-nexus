"""Immutable audit trail helpers."""
from __future__ import annotations

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from .models import AuditLog, User


def record(
    db: Session,
    *,
    action: str,
    user: User | None = None,
    request: Request | None = None,
    resource_type: str = "",
    resource_id: str = "",
    outcome: str = "success",
    detail: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else "system",
        role=user.role if user else "system",
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id or ""),
        outcome=outcome,
        ip=(request.client.host if request and request.client else ""),
        user_agent=(request.headers.get("user-agent", "")[:290] if request else ""),
        detail=detail or {},
    )
    db.add(entry)
    if commit:
        db.commit()
    return entry


def record_denied(db: Session, *, request: Request, user: User | None, action: str, reason: str, detail: dict | None = None) -> None:
    record(
        db,
        action=action,
        user=user,
        request=request,
        outcome="denied",
        detail={"reason": reason, **(detail or {})},
    )
