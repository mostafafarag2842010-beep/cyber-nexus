"""Authentication, MFA and API key management."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import record
from ..database import get_db
from ..models import ApiKey, User
from ..schemas import (
    ApiKeyCreate,
    ChangePasswordRequest,
    LoginRequest,
    MfaEnableRequest,
    RefreshRequest,
    TokenResponse,
    UserOut,
)
from ..security import (
    CurrentUser,
    create_access_token,
    create_refresh_token,
    decrypt_value,
    decode_token,
    encrypt_value,
    generate_api_key,
    hash_password,
    mask_secret,
    new_totp_secret,
    password_policy_errors,
    require_roles,
    totp_qr_data_uri,
    verify_password,
    verify_totp,
)
from ..settings import settings

router = APIRouter(prefix="/auth", tags=["auth"])
MAX_FAILED = 5
LOCK_MINUTES = 15


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    identity = payload.username.strip().lower()
    user = db.scalar(select(User).where((User.username == identity) | (User.email == identity)))
    if not user or not verify_password(payload.password, user.password_hash):
        if user:
            user.failed_logins += 1
            if user.failed_logins >= MAX_FAILED:
                user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=LOCK_MINUTES)
                user.failed_logins = 0
            db.add(user)
            db.commit()
        record(db, action="auth.login", request=request, user=user, outcome="failure",
               detail={"reason": "bad_credentials", "identity": identity})
        raise HTTPException(401, "بيانات الدخول غير صحيحة")

    if not user.is_active:
        raise HTTPException(403, "الحساب معطّل، راجع مدير النظام")
    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        raise HTTPException(423, "الحساب مقفل مؤقتاً بعد محاولات فاشلة")

    if user.mfa_enabled:
        if not payload.otp:
            raise HTTPException(401, "مطلوب رمز المصادقة الثنائية (MFA)")
        secret = decrypt_value(user.totp_secret_enc)
        if not verify_totp(secret, payload.otp):
            record(db, action="auth.mfa", request=request, user=user, outcome="failure")
            raise HTTPException(401, "رمز MFA غير صحيح")

    user.last_login_at = datetime.now(timezone.utc)
    user.failed_logins = 0
    user.locked_until = None
    db.add(user)
    db.commit()
    record(db, action="auth.login", request=request, user=user, detail={"mfa": user.mfa_enabled})
    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        expires_in=settings.access_token_ttl,
        user=UserOut.model_validate(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)):
    claims = decode_token(payload.refresh_token, "refresh")
    user = db.get(User, claims["sub"])
    if not user or not user.is_active:
        raise HTTPException(401, "جلسة غير صالحة")
    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        expires_in=settings.access_token_ttl,
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    return user


@router.post("/change-password")
def change_password(payload: ChangePasswordRequest, request: Request, user: CurrentUser, db: Session = Depends(get_db)):
    if not verify_password(payload.current_password, user.password_hash):
        record(db, action="auth.password_change", request=request, user=user, outcome="failure")
        raise HTTPException(400, "كلمة المرور الحالية غير صحيحة")
    errors = password_policy_errors(payload.new_password)
    if errors:
        raise HTTPException(400, "؛ ".join(errors))
    user.password_hash = hash_password(payload.new_password)
    db.add(user)
    db.commit()
    record(db, action="auth.password_change", request=request, user=user)
    return {"ok": True, "message": "تم تحديث كلمة المرور"}


@router.post("/mfa/setup")
def mfa_setup(user: CurrentUser, db: Session = Depends(get_db)):
    if user.mfa_enabled:
        raise HTTPException(409, "MFA مفعّل بالفعل")
    secret = new_totp_secret()
    user.totp_secret_enc = encrypt_value(secret)
    db.add(user)
    db.commit()
    return {
        "secret": secret,
        "otpauth_url": f"otpauth://totp/{settings.app_name}:{user.email}?secret={secret}&issuer={settings.app_name}",
        "qr": totp_qr_data_uri(secret, user.email),
        "next": "امسح الرمز ثم أكّد عبر POST /auth/mfa/enable مع الرمز المكوّن من 6 أرقام",
    }


@router.post("/mfa/enable")
def mfa_enable(payload: MfaEnableRequest, request: Request, user: CurrentUser, db: Session = Depends(get_db)):
    secret = decrypt_value(user.totp_secret_enc)
    if not secret:
        raise HTTPException(400, "ابدأ بـ /auth/mfa/setup أولاً")
    if not verify_totp(secret, payload.code):
        raise HTTPException(400, "رمز التحقق غير صحيح")
    user.mfa_enabled = True
    db.add(user)
    db.commit()
    record(db, action="auth.mfa_enabled", request=request, user=user)
    return {"ok": True, "message": "تم تفعيل المصادقة الثنائية"}


@router.post("/mfa/disable")
def mfa_disable(payload: MfaEnableRequest, request: Request, user: CurrentUser, db: Session = Depends(get_db)):
    secret = decrypt_value(user.totp_secret_enc)
    if not verify_totp(secret, payload.code):
        raise HTTPException(400, "رمز التحقق غير صحيح")
    if user.role in settings.mfa_required_roles:
        raise HTTPException(409, "هذا الدور يتطلب MFA إلزامياً")
    user.mfa_enabled = False
    user.totp_secret_enc = ""
    db.add(user)
    db.commit()
    record(db, action="auth.mfa_disabled", request=request, user=user)
    return {"ok": True}


@router.get("/api-keys")
def list_api_keys(user: CurrentUser, db: Session = Depends(get_db)):
    keys = db.scalars(select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc())).all()
    return [
        {"id": k.id, "name": k.name, "prefix": k.prefix, "scopes": k.scopes, "revoked": k.revoked,
         "created_at": k.created_at, "last_used_at": k.last_used_at}
        for k in keys
    ]


@router.post("/api-keys")
def create_api_key(payload: ApiKeyCreate, request: Request, user: CurrentUser, db: Session = Depends(get_db)):
    full, prefix, digest = generate_api_key()
    key = ApiKey(user_id=user.id, name=payload.name, prefix=prefix, key_hash=digest, scopes=payload.scopes)
    db.add(key)
    db.commit()
    record(db, action="auth.api_key_create", request=request, user=user, resource_type="api_key", resource_id=key.id)
    return {"id": key.id, "api_key": full, "prefix": prefix,
            "warning": "هذا المفتاح يُعرض مرة واحدة فقط. خزّنه في مدير أسرار."}


@router.delete("/api-keys/{key_id}")
def revoke_api_key(key_id: str, request: Request, user: CurrentUser, db: Session = Depends(get_db)):
    key = db.get(ApiKey, key_id)
    if not key or (key.user_id != user.id and user.role != "admin"):
        raise HTTPException(404, "المفتاح غير موجود")
    key.revoked = True
    db.add(key)
    db.commit()
    record(db, action="auth.api_key_revoke", request=request, user=user, resource_type="api_key", resource_id=key.id)
    return {"ok": True}


@router.get("/users", dependencies=[Depends(require_roles("admin", "manager"))])
def list_users(db: Session = Depends(get_db)):
    users = db.scalars(select(User).order_by(User.created_at.desc())).all()
    return [UserOut.model_validate(u) for u in users]


def _hash_preview(value: str) -> str:
    return mask_secret(value)
