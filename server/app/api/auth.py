from __future__ import annotations

from datetime import timedelta

import segno
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import settings
from ..db import get_db, set_bypass, utcnow
from ..deps import SESSION_COOKIE, CurrentUser, client_ip, get_current_user
from ..models import Tenant, User, UserSession
from ..security import (
    decrypt,
    encrypt,
    hash_password,
    new_session_token,
    new_totp_secret,
    password_problem,
    sha256_hex,
    totp_uri,
    verify_password,
    verify_totp,
)
from ..services.ratelimit import login_ip_limiter

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Invalid email or password"


class LoginIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=256)
    totp_code: str | None = Field(default=None, max_length=12)


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class CodeIn(BaseModel):
    code: str = Field(max_length=12)


class DisableMfaIn(BaseModel):
    password: str = Field(max_length=256)


def me_payload(db: Session, user: User) -> dict:
    set_bypass(db)
    if user.role == "platform_admin":
        tenants = db.scalars(select(Tenant).order_by(Tenant.name)).all()
    else:
        tenants = [user.tenant] if user.tenant else []
    return {
        "id": str(user.id),
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "tenant_id": str(user.tenant_id) if user.tenant_id else None,
        "mfa_enabled": user.totp_enabled,
        "tenants": [{"id": str(t.id), "name": t.name, "is_active": t.is_active} for t in tenants],
    }


def _start_session(db: Session, user: User, request: Request, response: Response) -> None:
    token = new_session_token()
    now = utcnow()
    db.add(
        UserSession(
            token_hash=sha256_hex(token), user_id=user.id, created_at=now, last_seen_at=now,
            expires_at=now + timedelta(hours=settings.session_hours), ip=client_ip(request),
            user_agent=request.headers.get("user-agent", "")[:300],
        )
    )
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, secure=settings.cookie_secure, samesite="strict",
        max_age=settings.session_hours * 3600, path="/",
    )


def _register_failure(db: Session, user: User, now) -> None:
    user.failed_logins = (user.failed_logins or 0) + 1
    if user.failed_logins >= settings.max_login_failures:
        user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
        user.failed_logins = 0


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not login_ip_limiter.allow(ip):
        raise HTTPException(429, "Too many sign-in attempts. Wait a few minutes and try again.")
    set_bypass(db)
    now = utcnow()
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    password_ok = verify_password(user.password_hash if user else None, body.password)  # always hash: no timing oracle

    if user is None:
        audit(db, "login.failed", actor="user", actor_name=body.email[:320], ip=ip, details={"reason": "unknown_user"})
        db.commit()
        raise HTTPException(401, GENERIC_LOGIN_ERROR)
    if user.locked_until and user.locked_until > now:
        audit(db, "login.failed", tenant_id=user.tenant_id, user=user, ip=ip, details={"reason": "locked"})
        db.commit()
        raise HTTPException(401, GENERIC_LOGIN_ERROR)
    if not password_ok or not user.is_active or (user.tenant is not None and not user.tenant.is_active):
        _register_failure(db, user, now)
        reason = "bad_password" if not password_ok else "disabled"
        audit(db, "login.failed", tenant_id=user.tenant_id, user=user, ip=ip, details={"reason": reason})
        db.commit()
        raise HTTPException(401, GENERIC_LOGIN_ERROR)

    if user.totp_enabled:
        if not body.totp_code:
            raise HTTPException(401, {"code": "mfa_required", "message": "Enter the 6-digit code from your authenticator app."})
        secret = decrypt(user.totp_secret_enc or "")
        step = verify_totp(secret, body.totp_code, user.totp_last_step) if secret else None
        if step is None:
            _register_failure(db, user, now)
            audit(db, "login.failed", tenant_id=user.tenant_id, user=user, ip=ip, details={"reason": "bad_mfa"})
            db.commit()
            raise HTTPException(401, {"code": "mfa_invalid", "message": "That code is not valid. Try the next one."})
        user.totp_last_step = step

    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    _start_session(db, user, request, response)
    audit(db, "login.success", tenant_id=user.tenant_id, user=user, ip=ip)
    db.commit()
    return me_payload(db, user)


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        set_bypass(db)
        db.execute(delete(UserSession).where(UserSession.token_hash == sha256_hex(token)))
        db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    return me_payload(db, cu.user)


@router.post("/password")
def change_password(body: PasswordIn, request: Request, response: Response,
                    cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    user = cu.user
    if not verify_password(user.password_hash, body.current_password):
        raise HTTPException(400, "Current password is incorrect")
    problem = password_problem(body.new_password)
    if problem:
        raise HTTPException(400, problem)
    set_bypass(db)
    user.password_hash = hash_password(body.new_password)
    user.password_changed_at = utcnow()
    # Sign out every other session; keep this browser signed in with a fresh session.
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    _start_session(db, user, request, response)
    audit(db, "user.password_changed", tenant_id=user.tenant_id, user=user, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/mfa/setup")
def mfa_setup(cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    user = cu.user
    if user.totp_enabled:
        raise HTTPException(400, "Two-factor authentication is already enabled")
    secret = new_totp_secret()
    set_bypass(db)
    user.totp_secret_enc = encrypt(secret)
    db.commit()
    uri = totp_uri(secret, user.email)
    return {"secret": secret, "otpauth_uri": uri, "qr_data_uri": segno.make(uri, error="m").svg_data_uri(scale=5)}


@router.post("/mfa/enable")
def mfa_enable(body: CodeIn, request: Request, cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    user = cu.user
    secret = decrypt(user.totp_secret_enc or "")
    if user.totp_enabled or not secret:
        raise HTTPException(400, "Start the setup first")
    step = verify_totp(secret, body.code, None)
    if step is None:
        raise HTTPException(400, "That code is not valid")
    set_bypass(db)
    user.totp_enabled, user.totp_last_step = True, step
    audit(db, "user.mfa_enabled", tenant_id=user.tenant_id, user=user, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/mfa/disable")
def mfa_disable(body: DisableMfaIn, request: Request, cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    user = cu.user
    if not verify_password(user.password_hash, body.password):
        raise HTTPException(400, "Password is incorrect")
    set_bypass(db)
    user.totp_enabled, user.totp_secret_enc, user.totp_last_step = False, None, None
    audit(db, "user.mfa_disabled", tenant_id=user.tenant_id, user=user, ip=client_ip(request))
    db.commit()
    return {"ok": True}
