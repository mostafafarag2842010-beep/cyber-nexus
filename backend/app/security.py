"""Authentication, authorisation, cryptography and rate limiting primitives."""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Annotated, Callable, Iterable

import bcrypt
import jwt
import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import get_db
from .models import ApiKey, User
from .settings import settings

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.api_prefix}/auth/token", auto_error=False)

_fernet = Fernet(settings.encryption_key.encode() if isinstance(settings.encryption_key, str) else settings.encryption_key)

ROLE_RANK = {"client_viewer": 1, "pentester": 2, "analyst": 3, "manager": 4, "admin": 5}


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def password_policy_errors(password: str) -> list[str]:
    errors: list[str] = []
    if len(password) < settings.password_min_length:
        errors.append(f"كلمة المرور يجب أن تكون {settings.password_min_length} حرفاً على الأقل")
    if not any(c.isupper() for c in password):
        errors.append("يجب أن تحتوي على حرف كبير")
    if not any(c.islower() for c in password):
        errors.append("يجب أن تحتوي على حرف صغير")
    if not any(c.isdigit() for c in password):
        errors.append("يجب أن تحتوي على رقم")
    if not any(not c.isalnum() for c in password):
        errors.append("يجب أن تحتوي على رمز خاص")
    return errors


# --------------------------------------------------------------------------- #
# Field-level encryption (TOTP secrets, phone numbers, integration keys)
# --------------------------------------------------------------------------- #
def encrypt_value(value: str) -> str:
    if not value:
        return ""
    return _fernet.encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_value(value: str) -> str:
    if not value:
        return ""
    try:
        return _fernet.decrypt(value.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


def mask_secret(value: str, keep: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "•" * max(4, len(value) - keep)


# --------------------------------------------------------------------------- #
# JWT
# --------------------------------------------------------------------------- #
def _encode(payload: dict, ttl: int, token_type: str) -> str:
    now = datetime.now(timezone.utc)
    body = {
        **payload,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
        "jti": secrets.token_hex(8),
        "typ": token_type,
        "iss": "cybernexus",
    }
    return jwt.encode(body, settings.secret_key, algorithm="HS256")


def create_access_token(user: User) -> str:
    return _encode({"sub": user.id, "role": user.role, "email": user.email}, settings.access_token_ttl, "access")


def create_refresh_token(user: User) -> str:
    return _encode({"sub": user.id, "role": user.role}, settings.refresh_token_ttl, "refresh")


def decode_token(token: str, expected: str = "access") -> dict:
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=["HS256"],
            issuer="cybernexus",
            options={"require": ["exp", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "انتهت صلاحية الجلسة، سجّل الدخول مجدداً")
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "رمز جلسة غير صالح")
    if payload.get("typ") != expected:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "نوع الرمز غير صحيح")
    return payload


# --------------------------------------------------------------------------- #
# TOTP / MFA
# --------------------------------------------------------------------------- #
def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=settings.app_name)


def totp_qr_data_uri(secret: str, email: str) -> str:
    img = qrcode.make(totp_uri(secret, email))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    try:
        return pyotp.TOTP(secret).verify(code.strip().replace(" ", ""), valid_window=1)
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# API keys
# --------------------------------------------------------------------------- #
def generate_api_key() -> tuple[str, str, str]:
    """Returns (full_key, prefix, hash)."""
    raw = secrets.token_urlsafe(32)
    prefix = "cnx_" + raw[:6]
    full = f"{prefix}.{raw}"
    return full, prefix, hashlib.sha256(full.encode()).hexdigest()


def hash_api_key(full: str) -> str:
    return hashlib.sha256(full.encode()).hexdigest()


# --------------------------------------------------------------------------- #
# Rate limiting (in-process token bucket; Redis can be plugged in production)
# --------------------------------------------------------------------------- #
class RateLimiter:
    def __init__(self, limit_per_minute: int) -> None:
        self.limit = limit_per_minute
        self.buckets: dict[str, list[float]] = {}

    def check(self, key: str) -> bool:
        now = time.time()
        window = self.buckets.setdefault(key, [])
        cutoff = now - 60
        while window and window[0] < cutoff:
            window.pop(0)
        if len(window) >= self.limit:
            return False
        window.append(now)
        if len(self.buckets) > 20000:
            self.buckets.clear()
        return True


limiter = RateLimiter(settings.rate_limit_per_minute)


# --------------------------------------------------------------------------- #
# Current user resolution (JWT or API key)
# --------------------------------------------------------------------------- #
def _user_from_token(db: Session, token: str) -> User:
    payload = decode_token(token, "access")
    user = db.get(User, payload["sub"])
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "الحساب غير موجود أو معطّل")
    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_423_LOCKED, "الحساب مقفل مؤقتاً بعد محاولات دخول فاشلة")
    return user


def get_current_user(
    request: Request,
    token: Annotated[str | None, Depends(oauth2_scheme)] = None,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    db: Session = Depends(get_db),
) -> User:
    if token:
        user = _user_from_token(db, token)
    elif x_api_key:
        digest = hash_api_key(x_api_key)
        record = db.scalar(select(ApiKey).where(ApiKey.key_hash == digest, ApiKey.revoked.is_(False)))
        if not record:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "مفتاح API غير صالح")
        record.last_used_at = datetime.now(timezone.utc)
        db.add(record)
        db.commit()
        user = db.get(User, record.user_id)
        if not user or not user.is_active:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "الحساب غير مفعّل")
    else:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "مطلوب مصادقة",
            headers={"WWW-Authenticate": "Bearer"},
        )

    client_ip = request.client.host if request.client else "unknown"
    if not limiter.check(f"{user.id}:{client_ip}"):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "تجاوزت حد الطلبات، انتظر دقيقة")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_roles(*roles: str) -> Callable:
    allowed = set(roles)

    def _dep(user: CurrentUser) -> User:
        if user.role not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "لا تملك الصلاحية لهذا الإجراء")
        return user

    return _dep


def require_min_role(minimum: str) -> Callable:
    threshold = ROLE_RANK[minimum]

    def _dep(user: CurrentUser) -> User:
        if ROLE_RANK.get(user.role, 0) < threshold:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "مستوى صلاحيتك لا يسمح بهذا الإجراء")
        return user

    return _dep


def sign_payload(payload: bytes) -> str:
    return hmac.new(settings.secret_key.encode(), payload, hashlib.sha256).hexdigest()


def safe_compare(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


def iter_roles() -> Iterable[str]:
    return ROLES_DISPLAY.keys()


ROLES_DISPLAY = {
    "admin": "مدير النظام",
    "manager": "مدير مشاريع",
    "analyst": "محلل أمني",
    "pentester": "مختبر اختراق",
    "client_viewer": "مشاهد عميل",
}
