"""Unit tests for security primitives."""
from __future__ import annotations

import time

import pyotp

from app.security import (
    create_access_token,
    decode_token,
    decrypt_value,
    encrypt_value,
    hash_password,
    hash_api_key,
    generate_api_key,
    mask_secret,
    new_totp_secret,
    password_policy_errors,
    verify_password,
    verify_totp,
)


class _FakeUser:
    id = "u1"
    email = "a@example.com"
    role = "analyst"


def test_password_hash_roundtrip():
    hashed = hash_password("Str0ng!Passphrase")
    assert hashed != "Str0ng!Passphrase"
    assert verify_password("Str0ng!Passphrase", hashed)
    assert not verify_password("wrong", hashed)


def test_password_policy():
    assert password_policy_errors("short") != []
    assert password_policy_errors("alllowercase123!") != []
    assert password_policy_errors("Strong!Passw0rd") == []


def test_jwt_roundtrip_and_type_confusion():
    token = create_access_token(_FakeUser())  # type: ignore[arg-type]
    claims = decode_token(token, "access")
    assert claims["sub"] == "u1" and claims["role"] == "analyst"
    try:
        decode_token(token, "refresh")
        raise AssertionError("type confusion must be rejected")
    except Exception as exc:  # HTTPException
        assert "نوع" in str(exc) or "401" in str(exc)


def test_field_encryption_roundtrip():
    secret = "JBSWY3DPEHPK3PXP"
    enc = encrypt_value(secret)
    assert enc != secret
    assert decrypt_value(enc) == secret
    assert decrypt_value("not-a-token") == ""
    assert mask_secret("supersecret") == "supe" + "•" * 7


def test_totp_flow():
    secret = new_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert verify_totp(secret, code)
    assert not verify_totp(secret, "000000")


def test_api_key_generation():
    full, prefix, digest = generate_api_key()
    assert full.startswith(prefix)
    assert digest == hash_api_key(full)
    assert len(digest) == 64
    assert full not in digest


def test_rate_limiter_bucket():
    from app.security import RateLimiter

    limiter = RateLimiter(3)
    key = f"test-{time.time()}"
    assert all(limiter.check(key) for _ in range(3))
    assert limiter.check(key) is False
