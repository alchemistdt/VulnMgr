"""Request dependencies: who is calling, and which company they may touch."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db, set_bypass, set_tenant, utcnow
from .models import ROLES, Tenant, User, UserSession
from .security import sha256_hex

SESSION_COOKIE = "vm_session"
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}


def client_ip(request: Request) -> str:
    # The reverse proxy (Caddy) sets X-Forwarded-For; uvicorn's --proxy-headers applies it.
    return request.client.host if request.client else ""


@dataclass
class CurrentUser:
    user: User
    session: UserSession

    @property
    def is_platform_admin(self) -> bool:
        return self.user.role == "platform_admin"

    def has_role(self, minimum: str) -> bool:
        return ROLE_RANK[self.user.role] >= ROLE_RANK[minimum]


def get_current_user(request: Request, db: Session = Depends(get_db)) -> CurrentUser:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "Not signed in")
    set_bypass(db)  # sessions/users are platform-level tables
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == sha256_hex(token)))
    now = utcnow()
    if sess is None or sess.expires_at <= now:
        raise HTTPException(401, "Session expired")
    user = sess.user
    if not user.is_active or (user.tenant is not None and not user.tenant.is_active):
        raise HTTPException(401, "Account disabled")
    if user.password_changed_at > sess.created_at:
        raise HTTPException(401, "Password changed; sign in again")
    if now - sess.last_seen_at > timedelta(minutes=1):
        sess.last_seen_at = now
        db.commit()
    set_tenant(db, None)  # drop bypass; tenant routes scope it explicitly
    return CurrentUser(user=user, session=sess)


def require_platform_admin(cu: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    if not cu.is_platform_admin:
        raise HTTPException(403, "Platform admin only")
    return cu


@dataclass
class TenantCtx:
    tenant: Tenant
    cu: CurrentUser
    db: Session

    @property
    def id(self) -> uuid.UUID:
        return self.tenant.id

    def require(self, minimum: str) -> None:
        if not self.cu.has_role(minimum):
            raise HTTPException(403, f"Requires role {minimum}")


def tenant_ctx(tenant_id: uuid.UUID, cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)) -> TenantCtx:
    """Resolve the company in the URL and scope the DB session to it.
    Users outside that company get 404 (not 403) so company IDs cannot be probed."""
    if not cu.is_platform_admin and cu.user.tenant_id != tenant_id:
        raise HTTPException(404, "Company not found")
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(404, "Company not found")
    set_tenant(db, tenant.id)
    return TenantCtx(tenant=tenant, cu=cu, db=db)
