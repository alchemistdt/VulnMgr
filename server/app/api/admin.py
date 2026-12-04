"""Company administration: agents, enrollment keys and downloads, users, audit log."""
from __future__ import annotations

import re
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import agent_ca_pem, settings
from ..db import get_db, set_bypass, utcnow
from ..deps import CurrentUser, TenantCtx, client_ip, get_current_user, require_platform_admin, tenant_ctx
from ..models import Agent, Asset, AuditLog, EnrollmentKey, User, UserSession
from ..security import decrypt, encrypt, hash_password, new_enrollment_key, password_problem, sha256_hex
from ..services import agent_builds, deploy
from .serializers import agent_out, enrollment_key_out, iso, user_out

router = APIRouter(prefix="/api/v1", tags=["admin"])
T = "/tenants/{tenant_id}"


# --- agents ---------------------------------------------------------------------

@router.get(T + "/agents")
def list_agents(ctx: TenantCtx = Depends(tenant_ctx), status: str = Query("", max_length=16)):
    stmt = select(Agent, Asset.hostname).join(Asset, Asset.id == Agent.asset_id).where(Agent.tenant_id == ctx.id)
    if status:
        stmt = stmt.where(Agent.status == status)
    out = []
    for ag, hostname in ctx.db.execute(stmt.order_by(Asset.hostname, Agent.enrolled_at.desc())).all():
        d = agent_out(ag)
        d["hostname"] = hostname
        out.append(d)
    return out


@router.post(T + "/agents/{agent_id}/revoke")
def revoke_agent(agent_id: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    ag = ctx.db.get(Agent, agent_id)
    if ag is None or ag.tenant_id != ctx.id:
        raise HTTPException(404, "Agent not found")
    ag.status, ag.revoked_at = "revoked", utcnow()
    audit(ctx.db, "agent.revoked", tenant_id=ctx.id, user=ctx.cu.user, target_type="agent", target_id=ag.id,
          ip=client_ip(request), details={"asset_id": str(ag.asset_id)})
    ctx.db.commit()
    return {"ok": True}


# --- enrollment keys ----------------------------------------------------------------

class KeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    max_agents: int | None = Field(default=None, ge=1, le=1_000_000)


@router.get(T + "/enrollment-keys")
def list_keys(ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    rows = ctx.db.scalars(
        select(EnrollmentKey).where(EnrollmentKey.tenant_id == ctx.id).order_by(EnrollmentKey.created_at.desc())
    ).all()
    return [enrollment_key_out(k) for k in rows]


@router.post(T + "/enrollment-keys", status_code=201)
def create_key(body: KeyCreate, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    full, key_id, secret = new_enrollment_key()
    k = EnrollmentKey(
        tenant_id=ctx.id, key_id=key_id, secret_hash=sha256_hex(secret), secret_enc=encrypt(full),
        name=body.name.strip(), created_by=ctx.cu.user.id, max_agents=body.max_agents,
        expires_at=utcnow() + timedelta(days=body.expires_in_days) if body.expires_in_days else None,
    )
    ctx.db.add(k)
    ctx.db.flush()
    audit(ctx.db, "enrollment_key.created", tenant_id=ctx.id, user=ctx.cu.user, target_type="enrollment_key",
          target_id=k.id, ip=client_ip(request), details={"name": k.name, "key_id": key_id})
    ctx.db.commit()
    out = enrollment_key_out(k)
    out["key"] = full
    return out


def _get_key(ctx: TenantCtx, key_uuid: uuid.UUID) -> EnrollmentKey:
    k = ctx.db.get(EnrollmentKey, key_uuid)
    if k is None or k.tenant_id != ctx.id:
        raise HTTPException(404, "Enrollment key not found")
    return k


@router.post(T + "/enrollment-keys/{key_uuid}/revoke")
def revoke_key(key_uuid: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    k = _get_key(ctx, key_uuid)
    if k.revoked_at is None:
        k.revoked_at = utcnow()
        audit(ctx.db, "enrollment_key.revoked", tenant_id=ctx.id, user=ctx.cu.user, target_type="enrollment_key",
              target_id=k.id, ip=client_ip(request), details={"name": k.name})
        ctx.db.commit()
    return enrollment_key_out(k)


@router.get(T + "/enrollment-keys/{key_uuid}/reveal")
def reveal_key(key_uuid: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    k = _get_key(ctx, key_uuid)
    full = decrypt(k.secret_enc)
    if not full:
        raise HTTPException(500, "Key cannot be decrypted (server secret changed?)")
    audit(ctx.db, "enrollment_key.revealed", tenant_id=ctx.id, user=ctx.cu.user, target_type="enrollment_key",
          target_id=k.id, ip=client_ip(request), details={"name": k.name})
    ctx.db.commit()
    return {"key": full}


@router.get("/agent-builds")
def list_builds(cu: CurrentUser = Depends(get_current_user)):
    return {"builds": agent_builds.available(), "server_url": settings.public_url, "ca_pinned": bool(agent_ca_pem())}


@router.get(T + "/enrollment-keys/{key_uuid}/download")
def download_agent(key_uuid: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx),
                   build: str = Query("setup", max_length=16)):
    ctx.require("company_admin")
    k = _get_key(ctx, key_uuid)
    if k.revoked_at is not None:
        raise HTTPException(409, "This key is revoked")
    full = decrypt(k.secret_enc)
    if not full:
        raise HTTPException(500, "Key cannot be decrypted (server secret changed?)")
    try:
        data = agent_builds.stamp(build, deploy.agent_embed_config(ctx.tenant, full))
    except agent_builds.BuildError as e:
        raise HTTPException(409, str(e)) from None
    slug = re.sub(r"[^a-z0-9]+", "-", ctx.tenant.name.lower()).strip("-")[:40] or "company"
    fname = f"vmagent-setup-{slug}.exe" if build == "setup" else (
        f"vmagent-{slug}.exe" if build == "modern" else f"vmagent-{slug}-{build}.exe")
    audit(ctx.db, "agent.downloaded", tenant_id=ctx.id, user=ctx.cu.user, target_type="enrollment_key",
          target_id=k.id, ip=client_ip(request), details={"build": build, "key": k.name})
    ctx.db.commit()
    return Response(
        content=data,
        media_type="application/vnd.microsoft.portable-executable",
        headers={"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"},
    )


# --- install script (default key, created automatically) -------------------------------

def _deploy_payload(ctx: TenantCtx, k: EnrollmentKey, full: str) -> dict:
    return {
        "server_url": settings.public_url,
        "ca_pinned": bool(agent_ca_pem()),
        "builds": agent_builds.available(),
        "key": enrollment_key_out(k),
        "filename": deploy.script_filename(ctx.tenant),
        "script": deploy.render_script(ctx.tenant, full),
    }


@router.get(T + "/deploy")
def get_deploy_script(request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    k, full = deploy.ensure_default_key(ctx.db, ctx.tenant, ctx.cu.user, client_ip(request))
    audit(ctx.db, "deploy_script.viewed", tenant_id=ctx.id, user=ctx.cu.user, target_type="enrollment_key",
          target_id=k.id, ip=client_ip(request))
    ctx.db.commit()
    return _deploy_payload(ctx, k, full)


@router.get(T + "/deploy/script.ps1")
def download_deploy_script(request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    k, full = deploy.ensure_default_key(ctx.db, ctx.tenant, ctx.cu.user, client_ip(request))
    audit(ctx.db, "deploy_script.downloaded", tenant_id=ctx.id, user=ctx.cu.user, target_type="enrollment_key",
          target_id=k.id, ip=client_ip(request))
    ctx.db.commit()
    # UTF-8 BOM so Windows PowerShell 5.1 reads non-ASCII company names correctly.
    body = "﻿" + deploy.render_script_file(ctx.tenant, full).replace("\n", "\r\n")
    return Response(
        content=body.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{deploy.script_filename(ctx.tenant)}"',
                 "Cache-Control": "no-store"},
    )


@router.post(T + "/deploy/rotate")
def rotate_deploy_key(request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    k, full = deploy.rotate_default_key(ctx.db, ctx.tenant, ctx.cu.user, client_ip(request))
    ctx.db.commit()
    return _deploy_payload(ctx, k, full)


# --- users ------------------------------------------------------------------------

TENANT_ROLES = ("viewer", "analyst", "company_admin")


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    name: str = Field(default="", max_length=200)
    role: str = Field(pattern="^(viewer|analyst|company_admin)$")
    password: str = Field(max_length=256)


class UserUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    role: str | None = Field(default=None, pattern="^(viewer|analyst|company_admin)$")
    is_active: bool | None = None
    password: str | None = Field(default=None, max_length=256)


@router.get(T + "/users")
def list_users(ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    rows = ctx.db.scalars(select(User).where(User.tenant_id == ctx.id).order_by(User.email)).all()
    return [user_out(u) for u in rows]


@router.post(T + "/users", status_code=201)
def create_user(body: UserCreate, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    problem = password_problem(body.password)
    if problem:
        raise HTTPException(400, problem)
    email = body.email.strip().lower()
    if ctx.db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "A user with this email already exists")
    u = User(email=email, name=body.name.strip(), role=body.role, tenant_id=ctx.id,
             password_hash=hash_password(body.password))
    ctx.db.add(u)
    ctx.db.flush()
    audit(ctx.db, "user.created", tenant_id=ctx.id, user=ctx.cu.user, target_type="user", target_id=u.id,
          ip=client_ip(request), details={"email": email, "role": body.role})
    ctx.db.commit()
    return user_out(u)


def _get_user(ctx: TenantCtx, user_id: uuid.UUID) -> User:
    u = ctx.db.get(User, user_id)
    if u is None or u.tenant_id != ctx.id:
        raise HTTPException(404, "User not found")
    return u


@router.patch(T + "/users/{user_id}")
def update_user(user_id: uuid.UUID, body: UserUpdate, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    u = _get_user(ctx, user_id)
    changes = body.model_dump(exclude_unset=True)
    if u.id == ctx.cu.user.id and (changes.get("is_active") is False or ("role" in changes and changes["role"] != u.role)):
        raise HTTPException(400, "You cannot disable or change the role of your own account")
    logged = {k: v for k, v in changes.items() if k != "password"}
    if changes.get("password"):
        problem = password_problem(changes["password"])
        if problem:
            raise HTTPException(400, problem)
        u.password_hash = hash_password(changes.pop("password"))
        u.password_changed_at = utcnow()
        logged["password_reset"] = True
    changes.pop("password", None)
    for k, v in changes.items():
        setattr(u, k, v)
    if changes.get("is_active") is False:
        ctx.db.execute(delete(UserSession).where(UserSession.user_id == u.id))
    audit(ctx.db, "user.updated", tenant_id=ctx.id, user=ctx.cu.user, target_type="user", target_id=u.id,
          ip=client_ip(request), details={"email": u.email, **logged})
    ctx.db.commit()
    return user_out(u)


@router.post(T + "/users/{user_id}/reset-mfa")
def reset_mfa(user_id: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    u = _get_user(ctx, user_id)
    u.totp_enabled, u.totp_secret_enc, u.totp_last_step = False, None, None
    audit(ctx.db, "user.mfa_reset", tenant_id=ctx.id, user=ctx.cu.user, target_type="user", target_id=u.id,
          ip=client_ip(request), details={"email": u.email})
    ctx.db.commit()
    return user_out(u)


# --- audit log ----------------------------------------------------------------------

def _audit_rows(db, stmt, limit: int, offset: int) -> dict:
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).offset(offset)).all()
    return {
        "total": total,
        "items": [
            {"id": r.id, "created_at": iso(r.created_at), "actor": r.actor, "actor_name": r.actor_name,
             "action": r.action, "target_type": r.target_type, "target_id": r.target_id, "details": r.details,
             "ip": r.ip, "tenant_id": str(r.tenant_id) if r.tenant_id else None}
            for r in rows
        ],
    }


@router.get(T + "/audit")
def tenant_audit(ctx: TenantCtx = Depends(tenant_ctx), limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    ctx.require("company_admin")
    return _audit_rows(ctx.db, select(AuditLog).where(AuditLog.tenant_id == ctx.id), limit, offset)


@router.get("/audit")
def platform_audit(cu: CurrentUser = Depends(require_platform_admin), db: Session = Depends(get_db),
                   limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    set_bypass(db)
    return _audit_rows(db, select(AuditLog), limit, offset)
