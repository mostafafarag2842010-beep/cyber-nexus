"""Pydantic contracts for the public API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)
    otp: str | None = Field(default=None, max_length=10)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: "UserOut"


class RefreshRequest(BaseModel):
    refresh_token: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=256)


class MfaEnableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class UserOut(ORMModel):
    id: str
    email: str
    username: str
    full_name: str
    role: str
    is_active: bool
    mfa_enabled: bool
    last_login_at: datetime | None = None
    created_at: datetime


class UserCreate(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=64)
    full_name: str = ""
    password: str = Field(min_length=8, max_length=256)
    role: Literal["admin", "manager", "analyst", "pentester", "client_viewer"] = "analyst"


class UserUpdate(BaseModel):
    full_name: str | None = None
    role: Literal["admin", "manager", "analyst", "pentester", "client_viewer"] | None = None
    is_active: bool | None = None


class ApiKeyCreate(BaseModel):
    name: str = Field(default="default", max_length=100)
    scopes: list[str] = Field(default_factory=list)


class ApiKeyOut(ORMModel):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    revoked: bool
    created_at: datetime
    last_used_at: datetime | None = None


# --------------------------------------------------------------------------- #
# Organisation
# --------------------------------------------------------------------------- #
class ClientCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    code: str = Field(min_length=2, max_length=32)
    contact_name: str = ""
    contact_email: str = ""
    phone: str = ""
    industry: str = ""
    notes: str = ""
    authorization_doc_ref: str = ""


class ClientOut(ORMModel):
    id: str
    name: str
    code: str
    contact_name: str
    contact_email: str
    phone: str
    industry: str
    status: str
    authorization_signed_at: datetime | None
    authorization_doc_ref: str
    notes: str
    created_at: datetime


class AuthorizationRequest(BaseModel):
    doc_ref: str = Field(min_length=2, max_length=255)


class ProjectCreate(BaseModel):
    client_id: str
    name: str = Field(min_length=2, max_length=200)
    code: str = Field(min_length=2, max_length=64)
    description: str = ""
    start_date: datetime | None = None
    end_date: datetime | None = None
    rules_of_engagement: str = ""


class ProjectOut(ORMModel):
    id: str
    client_id: str
    name: str
    code: str
    description: str
    status: str
    start_date: datetime | None
    end_date: datetime | None
    approved_at: datetime | None
    created_at: datetime


class ProjectStats(BaseModel):
    assets: int
    findings: int
    by_severity: dict[str, int]
    open_findings: int
    risk_score: float
    last_scan_at: datetime | None = None


class MemberAdd(BaseModel):
    user_id: str
    project_role: Literal["lead", "tester", "reviewer", "observer"] = "tester"


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    asset_type: Literal["ip", "cidr", "domain", "url", "android", "host"] = "ip"
    value: str = Field(min_length=1, max_length=512)
    environment: Literal["production", "staging", "development", "test"] = "production"
    criticality: Literal["critical", "high", "medium", "low"] = "medium"
    authorization_ref: str = ""
    owner: str = ""
    tags: list[str] = Field(default_factory=list)
    authorized: bool = False


class AssetOut(ORMModel):
    id: str
    project_id: str
    name: str
    asset_type: str
    value: str
    environment: str
    criticality: str
    authorized: bool
    authorization_ref: str
    owner: str
    tags: list[str]
    last_seen_at: datetime | None
    created_at: datetime


class AssetBulkCreate(BaseModel):
    assets: list[AssetCreate] = Field(min_length=1, max_length=500)


class ScopeCheckRequest(BaseModel):
    project_id: str
    target: str


class ScopeCheckResponse(BaseModel):
    allowed: bool
    reason: str
    normalized_target: str = ""
    asset_id: str | None = None
    snapshot: dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
class ScanRequest(BaseModel):
    project_id: str
    module: Literal[
        "network", "web", "firewall", "connections", "wifi",
        "android_device", "android_apk", "android_logs", "forensics_file", "malware_sample",
    ]
    target: str = ""
    asset_id: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class ScanJobOut(ORMModel):
    id: str
    project_id: str
    asset_id: str | None
    module: str
    target: str
    status: str
    engine: str
    progress: int
    error: str
    findings_count: int
    params: dict[str, Any]
    result: dict[str, Any]
    scope_snapshot: dict[str, Any]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class FindingOut(ORMModel):
    id: str
    project_id: str
    asset_id: str | None
    scan_job_id: str | None
    title: str
    category: str
    module: str
    severity: str
    cvss_score: float
    cvss_vector: str
    cve_id: str
    cwe_id: str
    description: str
    evidence: str
    recommendation: str
    references: list
    status: str
    assignee: str
    metadata_json: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class FindingUpdate(BaseModel):
    status: Literal["open", "triaged", "in_progress", "fixed", "retest", "closed", "accepted_risk", "false_positive"] | None = None
    assignee: str | None = None
    remediation_due: datetime | None = None


class DashboardOverview(BaseModel):
    projects: int
    assets: int
    findings: int
    open_findings: int
    by_severity: dict[str, int]
    risk_score: float
    scans_24h: int
    active_devices: int
    alerts: list[dict[str, Any]]
    trend: list[dict[str, Any]]
    recent_scans: list[dict[str, Any]]
    module_usage: dict[str, int]


# --------------------------------------------------------------------------- #
# Android / DFIR / tooling
# --------------------------------------------------------------------------- #
class DeviceOut(ORMModel):
    id: str
    serial: str
    model: str
    manufacturer: str
    android_version: str
    sdk_level: int
    status: str
    authorized: bool
    last_seen_at: datetime | None
    posture: dict[str, Any]


class CaseCreate(BaseModel):
    project_id: str | None = None
    title: str = Field(min_length=2, max_length=255)
    description: str = ""


class CaseOut(ORMModel):
    id: str
    project_id: str | None
    case_number: str
    title: str
    description: str
    status: str
    analyst: str
    timeline: list
    created_at: datetime


class EvidenceOut(ORMModel):
    id: str
    case_id: str
    filename: str
    size: int
    mime: str
    md5: str
    sha1: str
    sha256: str
    entropy: float
    file_type: str
    metadata_json: dict[str, Any]
    custody: list
    acquired_by: str
    created_at: datetime


class SampleOut(ORMModel):
    id: str
    project_id: str | None
    filename: str
    size: int
    sha256: str
    md5: str
    verdict: str
    score: float
    family_guess: str
    iocs: dict[str, Any]
    report: dict[str, Any]
    created_at: datetime


class DatasetRequest(BaseModel):
    dataset: Literal["people", "customers", "companies", "transactions", "api_payloads", "health_records"]
    count: int = Field(default=100, ge=1, le=10000)
    seed: int | None = None
    locale: Literal["mixed", "ar", "en"] = "mixed"
    formats: list[Literal["json", "csv", "sql"]] = Field(default_factory=lambda: ["json"])
    name: str = "dataset"
    project_id: str | None = None


class ReportRequest(BaseModel):
    project_id: str
    title: str = "التقرير الأمني"
    report_type: Literal["technical", "executive"] = "technical"
    formats: list[Literal["pdf", "html", "csv", "json"]] = Field(default_factory=lambda: ["pdf"])


class AuditOut(ORMModel):
    id: int
    created_at: datetime
    user_id: str | None
    username: str
    role: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    ip: str
    detail: dict[str, Any]


TokenResponse.model_rebuild()
