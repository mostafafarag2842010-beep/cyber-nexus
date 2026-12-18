"""Clients, projects, assets, users and the enterprise dashboard."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import Select, and_, desc, func, select
from sqlalchemy.orm import Session

from ..audit import record
from ..database import get_db
from ..models import (
    Alert,
    AndroidDevice,
    Asset,
    AuditLog,
    Client,
    Finding,
    Project,
    ProjectMember,
    ScanJob,
    User,
)
from ..schemas import (
    AssetBulkCreate,
    AssetCreate,
    AssetOut,
    ClientCreate,
    ClientOut,
    DashboardOverview,
    MemberAdd,
    ProjectCreate,
    ProjectOut,
    ProjectStats,
    ScopeCheckRequest,
    ScopeCheckResponse,
    UserCreate,
    UserOut,
    UserUpdate,
)
from ..scope import evaluate as scope_evaluate
from ..security import (
    CurrentUser,
    generate_api_key,
    hash_password,
    password_policy_errors,
    require_min_role,
    require_roles,
)
from ..settings import settings
from .common import ensure_project_access, paginate, project_or_404, severity_counts

router = APIRouter(tags=["organisation"])


# --------------------------------------------------------------------------- #
# Clients
# --------------------------------------------------------------------------- #
@router.get("/clients")
def list_clients(db: Session = Depends(get_db), user: CurrentUser = None,
                 page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
    query = select(Client).order_by(Client.created_at.desc())
    result = paginate(query, page, size, db, Client)
    result["items"] = [ClientOut.model_validate(c) for c in result["items"]]
    return result


@router.post("/clients", response_model=ClientOut, status_code=201)
def create_client(payload: ClientCreate, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_min_role("manager"))):
    if db.scalar(select(Client).where((Client.name == payload.name) | (Client.code == payload.code))):
        raise HTTPException(409, "عميل بنفس الاسم أو الرمز موجود مسبقاً")
    client = Client(**payload.model_dump())
    db.add(client)
    db.commit()
    record(db, action="client.create", request=request, user=user, resource_type="client", resource_id=client.id,
           detail={"name": client.name})
    return client


@router.get("/clients/{client_id}", response_model=ClientOut)
def get_client(client_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    client = db.get(Client, client_id)
    if not client:
        raise HTTPException(404, "العميل غير موجود")
    return client


@router.patch("/clients/{client_id}", response_model=ClientOut)
def update_client(client_id: str, payload: dict[str, Any], request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_min_role("manager"))):
    client = db.get(Client, client_id)
    if not client:
        raise HTTPException(404, "العميل غير موجود")
    allowed = {"name", "contact_name", "contact_email", "phone", "industry", "status", "notes", "authorization_doc_ref"}
    for key, value in payload.items():
        if key in allowed:
            setattr(client, key, value)
    db.add(client)
    db.commit()
    record(db, action="client.update", request=request, user=user, resource_type="client", resource_id=client.id,
           detail={"fields": sorted(set(payload) & allowed)})
    return client


@router.post("/clients/{client_id}/authorize", response_model=ClientOut)
def authorize_client(client_id: str, payload: dict[str, str], request: Request, db: Session = Depends(get_db),
                     user: User = Depends(require_min_role("manager"))):
    """Register the signed authorisation document that unlocks scanning."""
    client = db.get(Client, client_id)
    if not client:
        raise HTTPException(404, "العميل غير موجود")
    doc_ref = (payload.get("doc_ref") or "").strip()
    if len(doc_ref) < 2:
        raise HTTPException(400, "مرجع مستند التفويض مطلوب")
    client.authorization_doc_ref = doc_ref
    client.authorization_signed_at = datetime.now(timezone.utc)
    db.add(client)
    db.commit()
    record(db, action="client.authorize", request=request, user=user, resource_type="client",
           resource_id=client.id, detail={"doc_ref": doc_ref})
    return client


# --------------------------------------------------------------------------- #
# Projects
# --------------------------------------------------------------------------- #
def _project_query(user: User) -> Select:
    query = select(Project).order_by(Project.created_at.desc())
    if user.role in ("admin", "manager", "analyst"):
        return query
    member_ids = select(ProjectMember.project_id).where(ProjectMember.user_id == user.id)
    return query.where(Project.id.in_(member_ids))


@router.get("/projects")
def list_projects(db: Session = Depends(get_db), user: CurrentUser = None,
                  status: str | None = None, client_id: str | None = None,
                  page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
    query = _project_query(user)
    if status:
        query = query.where(Project.status == status)
    if client_id:
        query = query.where(Project.client_id == client_id)
    result = paginate(query, page, size, db, Project)
    result["items"] = [ProjectOut.model_validate(p) for p in result["items"]]
    return result


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(payload: ProjectCreate, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_min_role("manager"))):
    if not db.get(Client, payload.client_id):
        raise HTTPException(404, "العميل غير موجود")
    if db.scalar(select(Project).where(Project.code == payload.code)):
        raise HTTPException(409, "رمز المشروع مستخدم مسبقاً")
    project = Project(**payload.model_dump(), created_by=user.id, status="draft")
    db.add(project)
    db.commit()
    record(db, action="project.create", request=request, user=user, resource_type="project", resource_id=project.id)
    return project


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    return ensure_project_access(db, user, project_id)


@router.post("/projects/{project_id}/submit", response_model=ProjectOut)
def submit_project(project_id: str, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_min_role("analyst"))):
    project = ensure_project_access(db, user, project_id)
    if project.status not in ("draft", "pending_approval"):
        raise HTTPException(409, f"لا يمكن تقديم مشروع في حالة {project.status}")
    project.status = "pending_approval"
    db.add(project)
    db.commit()
    record(db, action="project.submit", request=request, user=user, resource_type="project", resource_id=project.id)
    return project


@router.post("/projects/{project_id}/approve", response_model=ProjectOut)
def approve_project(project_id: str, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_min_role("manager"))):
    project = project_or_404(db, project_id)
    client = db.get(Client, project.client_id)
    if settings.require_scope_approval and (not client or not client.authorization_signed_at):
        raise HTTPException(409, "لا يمكن اعتماد المشروع قبل تسجيل تفويض موقّع من العميل")
    assets = db.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    if not assets:
        raise HTTPException(409, "أضف أصلاً واحداً على الأقل قبل الاعتماد")
    project.status = "approved"
    project.approved_by = user.id
    project.approved_at = datetime.now(timezone.utc)
    db.add(project)
    db.commit()
    record(db, action="project.approve", request=request, user=user, resource_type="project", resource_id=project.id,
           detail={"assets": len(assets), "client_authorization": bool(client and client.authorization_signed_at)})
    return project


@router.get("/projects/{project_id}/stats", response_model=ProjectStats)
def project_stats(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    ensure_project_access(db, user, project_id)
    assets = db.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    findings = db.scalars(select(Finding).where(Finding.project_id == project_id)).all()
    counts = severity_counts(findings)
    open_count = sum(1 for f in findings if f.status not in ("fixed", "closed", "false_positive"))
    weights = {"critical": 10, "high": 7, "medium": 4, "low": 1.5, "info": 0}
    risk = min(100.0, sum(weights.get(f.severity, 0) for f in findings) / max(1, len(assets)) * 2) if findings else 0.0
    last_job = db.scalar(
        select(ScanJob).where(ScanJob.project_id == project_id).order_by(desc(ScanJob.created_at)).limit(1)
    )
    return ProjectStats(
        assets=len(assets), findings=len(findings), by_severity=counts, open_findings=open_count,
        risk_score=round(risk, 1), last_scan_at=last_job.created_at if last_job else None,
    )


@router.get("/projects/{project_id}/members")
def list_members(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    ensure_project_access(db, user, project_id)
    rows = db.execute(
        select(ProjectMember, User).join(User, User.id == ProjectMember.user_id).where(ProjectMember.project_id == project_id)
    ).all()
    return [
        {"user_id": u.id, "username": u.username, "full_name": u.full_name, "role": u.role, "project_role": m.project_role}
        for m, u in rows
    ]


@router.post("/projects/{project_id}/members", status_code=201)
def add_member(project_id: str, payload: MemberAdd, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_min_role("manager"))):
    project_or_404(db, project_id)
    if not db.get(User, payload.user_id):
        raise HTTPException(404, "المستخدم غير موجود")
    existing = db.scalar(
        select(ProjectMember).where(ProjectMember.project_id == project_id, ProjectMember.user_id == payload.user_id)
    )
    if existing:
        existing.project_role = payload.project_role
        db.add(existing)
    else:
        db.add(ProjectMember(project_id=project_id, user_id=payload.user_id, project_role=payload.project_role))
    db.commit()
    record(db, action="project.member_add", request=request, user=user, resource_type="project",
           resource_id=project_id, detail={"user_id": payload.user_id, "role": payload.project_role})
    return {"ok": True}


@router.delete("/projects/{project_id}/members/{user_id}")
def remove_member(project_id: str, user_id: str, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_min_role("manager"))):
    member = db.scalar(
        select(ProjectMember).where(ProjectMember.project_id == project_id, ProjectMember.user_id == user_id)
    )
    if not member:
        raise HTTPException(404, "العضوية غير موجودة")
    db.delete(member)
    db.commit()
    record(db, action="project.member_remove", request=request, user=user, resource_type="project",
           resource_id=project_id, detail={"user_id": user_id})
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Assets
# --------------------------------------------------------------------------- #
@router.get("/projects/{project_id}/assets")
def list_assets(project_id: str, db: Session = Depends(get_db), user: CurrentUser = None):
    ensure_project_access(db, user, project_id)
    rows = db.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.created_at.desc())).all()
    return [AssetOut.model_validate(a) for a in rows]


@router.post("/projects/{project_id}/assets", response_model=AssetOut, status_code=201)
def create_asset(project_id: str, payload: AssetCreate, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_min_role("analyst"))):
    project = ensure_project_access(db, user, project_id)
    if project.status == "closed":
        raise HTTPException(409, "المشروع مغلق")
    asset = Asset(project_id=project_id, **payload.model_dump())
    if asset.authorized and not asset.authorization_ref:
        asset.authorization_ref = f"project:{project.code}"
    db.add(asset)
    db.commit()
    record(db, action="asset.create", request=request, user=user, resource_type="asset", resource_id=asset.id,
           detail={"value": asset.value, "type": asset.asset_type, "authorized": asset.authorized})
    return asset


@router.post("/projects/{project_id}/assets/bulk")
def bulk_create_assets(project_id: str, payload: AssetBulkCreate, request: Request, db: Session = Depends(get_db),
                       user: User = Depends(require_min_role("analyst"))):
    project = ensure_project_access(db, user, project_id)
    created, skipped = [], []
    for item in payload.assets:
        exists = db.scalar(
            select(Asset).where(Asset.project_id == project_id, Asset.value == item.value)
        )
        if exists:
            skipped.append(item.value)
            continue
        asset = Asset(project_id=project_id, **item.model_dump())
        if asset.authorized and not asset.authorization_ref:
            asset.authorization_ref = f"project:{project.code}"
        db.add(asset)
        created.append(item.value)
    db.commit()
    record(db, action="asset.bulk_import", request=request, user=user, resource_type="project",
           resource_id=project_id, detail={"created": len(created), "skipped": len(skipped)})
    return {"created": created, "skipped": skipped, "count": len(created)}


@router.patch("/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: str, payload: dict[str, Any], request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_min_role("analyst"))):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "الأصل غير موجود")
    ensure_project_access(db, user, asset.project_id)
    allowed = {"name", "value", "environment", "criticality", "authorized", "authorization_ref", "owner", "tags"}
    for key, value in payload.items():
        if key in allowed:
            setattr(asset, key, value)
    db.add(asset)
    db.commit()
    record(db, action="asset.update", request=request, user=user, resource_type="asset", resource_id=asset.id,
           detail={"fields": sorted(set(payload) & allowed), "authorized": asset.authorized})
    return asset


@router.delete("/assets/{asset_id}")
def delete_asset(asset_id: str, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_min_role("manager"))):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "الأصل غير موجود")
    db.delete(asset)
    db.commit()
    record(db, action="asset.delete", request=request, user=user, resource_type="asset", resource_id=asset_id)
    return {"ok": True}


@router.post("/scope/check", response_model=ScopeCheckResponse)
def scope_check(payload: ScopeCheckRequest, db: Session = Depends(get_db), user: CurrentUser = None):
    decision = scope_evaluate(db, payload.project_id, payload.target)
    return ScopeCheckResponse(
        allowed=decision.allowed,
        reason=decision.reason,
        normalized_target=decision.normalized_target,
        asset_id=decision.asset.id if decision.asset else None,
        snapshot=decision.snapshot or {},
    )


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #
@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_roles("admin"))):
    if db.scalar(select(User).where((User.email == payload.email) | (User.username == payload.username))):
        raise HTTPException(409, "البريد أو اسم المستخدم مستخدم مسبقاً")
    errors = password_policy_errors(payload.password)
    if errors:
        raise HTTPException(400, "؛ ".join(errors))
    user = User(
        email=payload.email, username=payload.username, full_name=payload.full_name,
        role=payload.role, password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    record(db, action="user.create", request=request, user=admin, resource_type="user", resource_id=user.id,
           detail={"role": user.role})
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: str, payload: UserUpdate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_roles("admin"))):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "المستخدم غير موجود")
    for key, value in payload.model_dump(exclude_none=True).items():
        setattr(user, key, value)
    db.add(user)
    db.commit()
    record(db, action="user.update", request=request, user=admin, resource_type="user", resource_id=user.id,
           detail=payload.model_dump(exclude_none=True))
    return user


@router.delete("/users/{user_id}")
def deactivate_user(user_id: str, request: Request, db: Session = Depends(get_db),
                    admin: User = Depends(require_roles("admin"))):
    if user_id == admin.id:
        raise HTTPException(409, "لا يمكن تعطيل حسابك الخاص")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "المستخدم غير موجود")
    user.is_active = False
    db.add(user)
    db.commit()
    record(db, action="user.deactivate", request=request, user=admin, resource_type="user", resource_id=user_id)
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Dashboard
# --------------------------------------------------------------------------- #
@router.get("/dashboard/overview", response_model=DashboardOverview)
def dashboard(db: Session = Depends(get_db), user: CurrentUser = None):
    project_ids = [p.id for p in db.scalars(_project_query(user)).all()]
    if not project_ids:
        return DashboardOverview(
            projects=0, assets=0, findings=0, open_findings=0, by_severity={k: 0 for k in ("critical", "high", "medium", "low", "info")},
            risk_score=0.0, scans_24h=0, active_devices=0, alerts=[], trend=[], recent_scans=[], module_usage={},
        )
    assets = db.scalars(select(Asset).where(Asset.project_id.in_(project_ids))).all()
    findings = db.scalars(select(Finding).where(Finding.project_id.in_(project_ids))).all()
    counts = severity_counts(findings)
    open_count = sum(1 for f in findings if f.status not in ("fixed", "closed", "false_positive"))
    weights = {"critical": 10, "high": 7, "medium": 4, "low": 1.5, "info": 0}
    risk = min(100.0, sum(weights.get(f.severity, 0) for f in findings) / max(1, len(assets)) * 2) if findings else 0.0

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    scans_24h = db.scalar(
        select(func.count()).select_from(ScanJob).where(ScanJob.project_id.in_(project_ids), ScanJob.created_at >= since)
    ) or 0
    devices = db.scalar(select(func.count()).select_from(AndroidDevice).where(AndroidDevice.authorized.is_(True))) or 0

    alerts = db.scalars(
        select(Alert).where(Alert.project_id.in_(project_ids), Alert.acknowledged.is_(False))
        .order_by(desc(Alert.created_at)).limit(8)
    ).all()

    # 14-day trend
    trend = []
    for i in range(13, -1, -1):
        day = (datetime.now(timezone.utc) - timedelta(days=i)).date()
        start = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
        end = start + timedelta(days=1)
        def _aware(dt):
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

        day_findings = [f for f in findings if start <= _aware(f.created_at) < end]
        trend.append({"date": day.isoformat(), "findings": len(day_findings),
                      "critical": sum(1 for f in day_findings if f.severity == "critical"),
                      "high": sum(1 for f in day_findings if f.severity == "high")})

    recent = db.scalars(
        select(ScanJob).where(ScanJob.project_id.in_(project_ids)).order_by(desc(ScanJob.created_at)).limit(6)
    ).all()

    usage: dict[str, int] = {}
    for job in db.scalars(select(ScanJob).where(ScanJob.project_id.in_(project_ids))).all():
        usage[job.module] = usage.get(job.module, 0) + 1

    return DashboardOverview(
        projects=len(project_ids),
        assets=len(assets),
        findings=len(findings),
        open_findings=open_count,
        by_severity=counts,
        risk_score=round(risk, 1),
        scans_24h=scans_24h,
        active_devices=devices,
        alerts=[{"id": a.id, "severity": a.severity, "title": a.title, "message": a.message,
                 "source": a.source, "created_at": a.created_at.isoformat()} for a in alerts],
        trend=trend,
        recent_scans=[{"id": j.id, "module": j.module, "target": j.target, "status": j.status,
                       "progress": j.progress, "findings": j.findings_count,
                       "created_at": j.created_at.isoformat()} for j in recent],
        module_usage=usage,
    )


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: str, request: Request, db: Session = Depends(get_db), user: CurrentUser = None):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "التنبيه غير موجود")
    alert.acknowledged = True
    db.add(alert)
    db.commit()
    record(db, action="alert.acknowledge", request=request, user=user, resource_type="alert", resource_id=alert_id)
    return {"ok": True}


@router.get("/audit")
def audit_logs(db: Session = Depends(get_db), user: User = Depends(require_min_role("manager")),
               action: str | None = None, outcome: str | None = None,
               page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
    query = select(AuditLog).order_by(desc(AuditLog.created_at))
    if action:
        query = query.where(AuditLog.action.like(f"{action}%"))
    if outcome:
        query = query.where(AuditLog.outcome == outcome)
    result = paginate(query, page, size, db, AuditLog)
    return {
        "total": result["total"], "page": result["page"], "size": result["size"],
        "items": [
            {"id": a.id, "created_at": a.created_at, "username": a.username, "role": a.role,
             "action": a.action, "resource_type": a.resource_type, "resource_id": a.resource_id,
             "outcome": a.outcome, "ip": a.ip, "detail": a.detail}
            for a in result["items"]
        ],
    }
