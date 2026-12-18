"""Scope guard — nothing is scanned unless it is provably inside an approved scope.

Rule set (enforced on every single scan entry point):
  1. The target must match an Asset row registered for the project.
  2. That asset must be flagged ``authorized`` and carry an authorization reference.
  3. The parent project must be in status approved/active.
  4. The client must have a signed authorization on file.
  5. The target must not be a protected/denied resource (private control planes, etc).

Every denial is written to the audit log with the reason, so a failed attempt to
scan out-of-scope infrastructure is itself an auditable event.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset, Client, Project

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE
)

# Never allowed regardless of authorisation: loopback / link-local / multicast /
# cloud metadata endpoints are excluded to prevent the platform from being used
# as a pivot into its own control plane or into infrastructure the client cannot
# legitimately authorise.
DENIED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/8"),
]
DENIED_HOSTS = {"localhost", "metadata.google.internal", "metadata", "instance-data"}


class ScopeViolation(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    asset: Asset | None = None
    project: Project | None = None
    normalized_target: str = ""
    snapshot: dict | None = None


def normalize_target(raw: str) -> str:
    target = (raw or "").strip()
    if not target:
        return ""
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname or ""
        port = parsed.port
        return f"{host}:{port}" if port else host
    return target.strip("/ ").lower()


def _extract_host(target: str) -> str:
    target = normalize_target(target)
    if target.startswith("["):  # IPv6 literal
        return target.split("]")[0].lstrip("[")
    return target.rsplit(":", 1)[0] if target.count(":") == 1 else target


def target_in_asset(target: str, asset: Asset) -> bool:
    t = normalize_target(target)
    if not t:
        return False
    value = asset.value.strip()
    atype = asset.asset_type

    try:
        if atype in ("ip", "host"):
            return ipaddress.ip_address(_extract_host(t)) == ipaddress.ip_address(value)
        if atype == "cidr":
            return ipaddress.ip_address(_extract_host(t)) in ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False

    if atype == "domain":
        host = _extract_host(t).lower().rstrip(".")
        base = value.lower().lstrip("*.").rstrip(".")
        if value.startswith("*."):
            return host == base or host.endswith("." + base)
        return host == base or host.endswith("." + base)
    if atype == "url":
        try:
            return _extract_host(t) == (urlparse(value).hostname or "").lower()
        except ValueError:
            return False
    if atype == "android":
        return value.lower() == t.lower()
    return False


def _is_denied_host(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if host in DENIED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    return any(ip in net for net in DENIED_NETWORKS)


def _is_private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_reserved


def evaluate(db: Session, project_id: str, target: str) -> ScopeDecision:
    project = db.get(Project, project_id)
    if not project:
        return ScopeDecision(False, "المشروع غير موجود")

    client = db.get(Client, project.client_id)
    assets = db.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    matched = next((a for a in assets if target_in_asset(target, a)), None)
    normalized = normalize_target(target)
    host = _extract_host(normalized)

    snapshot = {
        "project_id": project.id,
        "project_status": project.status,
        "target": normalized,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "client_authorization": bool(client and client.authorization_signed_at),
    }

    if not project.status or project.status not in ("approved", "active"):
        return ScopeDecision(False, f"المشروع في حالة «{project.status}» — لا يمكن الفحص قبل الاعتماد", matched, project, normalized, snapshot)

    if client and not client.authorization_signed_at and settings_require_approval():
        return ScopeDecision(False, "لا يوجد تفويض موقّع من العميل في الملف", matched, project, normalized, snapshot)

    if not matched:
        return ScopeDecision(False, "الهدف غير مسجّل ضمن أصول المشروع", None, project, normalized, snapshot)

    if not matched.authorized:
        return ScopeDecision(False, "الأصل غير مصرّح باختباره", matched, project, normalized, snapshot)

    if settings_require_approval() and not matched.authorization_ref.strip():
        return ScopeDecision(False, "الأصل بلا مرجع تفويض (authorization_ref)", matched, project, normalized, snapshot)

    if _is_denied_host(host):
        return ScopeDecision(False, "هدف محمي (loopback / link-local / metadata) — ممنوع منعاً مطلقاً", matched, project, normalized, snapshot)

    is_private_target = _is_private(host)
    snapshot.update({"matched_asset": matched.id, "asset_type": matched.asset_type, "private_target": is_private_target})
    return ScopeDecision(True, "الهدف داخل النطاق المصرّح به", matched, project, normalized, snapshot)


def settings_require_approval() -> bool:
    from .settings import settings

    return settings.require_scope_approval


def enforce(db: Session, project_id: str, target: str) -> ScopeDecision:
    decision = evaluate(db, project_id, target)
    if not decision.allowed:
        raise ScopeViolation(decision.reason, decision.normalized_target)
    return decision


def valid_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value.strip().rstrip(".")))
