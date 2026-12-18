"""Scope-guard tests — the platform's hardest safety invariant."""
from __future__ import annotations

import pytest

from app.models import Asset
from app.scope import ScopeViolation, enforce, evaluate, normalize_target, target_in_asset


def _asset(**kw) -> Asset:
    base = dict(id="a1", project_id="p1", name="x", asset_type="ip", value="10.0.0.5",
                environment="production", criticality="medium", authorized=True,
                authorization_ref="DOC-1", owner="", tags=[])
    base.update(kw)
    return Asset(**base)


@pytest.mark.parametrize(
    "target,asset,expected",
    [
        ("10.0.0.5", _asset(value="10.0.0.5"), True),
        ("10.0.0.6", _asset(value="10.0.0.5"), False),
        ("10.0.0.9", _asset(asset_type="cidr", value="10.0.0.0/24"), True),
        ("10.0.1.9", _asset(asset_type="cidr", value="10.0.0.0/24"), False),
        ("app.example.com", _asset(asset_type="domain", value="example.com"), True),
        ("example.com", _asset(asset_type="domain", value="example.com"), True),
        ("notexample.com", _asset(asset_type="domain", value="example.com"), False),
        ("api.example.com", _asset(asset_type="domain", value="*.example.com"), True),
        ("example.com:8443", _asset(asset_type="domain", value="example.com"), True),
        ("https://example.com/login", _asset(asset_type="url", value="https://example.com"), True),
    ],
)
def test_target_matching(target, asset, expected):
    assert target_in_asset(target, asset) is expected


def test_normalize_target():
    assert normalize_target("https://Example.com:8443/path") == "example.com:8443"
    assert normalize_target("example.com/") == "example.com"


def test_denied_special_hosts():
    db = _FakeDB({"p1": _FakeProject(), "a1": _asset(value="127.0.0.1")})
    decision = evaluate(db, "p1", "127.0.0.1")
    assert decision.allowed is False
    assert "محمي" in decision.reason


def test_project_not_approved():
    db = _FakeDB({"p1": _FakeProject(status="draft"), "a1": _asset()})
    decision = evaluate(db, "p1", "10.0.0.5")
    assert decision.allowed is False
    assert "المشروع" in decision.reason


def test_unregistered_target():
    db = _FakeDB({"p1": _FakeProject(), "a1": _asset()})
    decision = evaluate(db, "p1", "8.8.8.8")
    assert decision.allowed is False
    assert "غير مسجّل" in decision.reason


def test_unauthorised_asset():
    db = _FakeDB({"p1": _FakeProject(), "a1": _asset(authorized=False)})
    assert evaluate(db, "p1", "10.0.0.5").allowed is False


def test_enforce_raises():
    db = _FakeDB({"p1": _FakeProject(), "a1": _asset()})
    with pytest.raises(ScopeViolation):
        enforce(db, "p1", "1.2.3.4")


def test_allowed_snapshot():
    db = _FakeDB({"p1": _FakeProject(), "a1": _asset()})
    decision = evaluate(db, "p1", "10.0.0.5")
    assert decision.allowed
    assert decision.snapshot["project_status"] == "approved"
    assert decision.snapshot["matched_asset"] == "a1"


# --- minimal session double ------------------------------------------------- #
class _FakeQuery:
    def __init__(self, items):
        self.items = items

    def all(self):
        return self.items

    def where(self, *a, **k):
        return self

    def order_by(self, *a, **k):
        return self


class _FakeProject:
    def __init__(self, status="approved", client_id="c1"):
        self.id = "p1"
        self.status = status
        self.client_id = client_id


class _FakeClient:
    def __init__(self, signed=True):
        from datetime import datetime, timezone

        self.authorization_signed_at = datetime.now(timezone.utc) if signed else None


class _FakeDB:
    def __init__(self, rows: dict):
        self.rows = rows
        self.assets = [v for v in rows.values() if isinstance(v, Asset)]

    def get(self, model, key):  # noqa: ARG002
        value = self.rows.get(key)
        if isinstance(value, _FakeProject):
            return value
        if value is None and model.__name__ == "Client":
            return _FakeClient()
        return value

    def scalars(self, query):  # noqa: ARG002
        return _FakeQuery(self.assets)
