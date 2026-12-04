from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import settings
from ..db import get_db, set_bypass, utcnow
from ..deps import CurrentUser, TenantCtx, client_ip, get_current_user, require_platform_admin, tenant_ctx
from ..models import Agent, Asset, AssetMissingUpdate, Finding, Tenant
from .serializers import iso, tenant_out

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])


class TenantCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)


class TenantUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    is_active: bool | None = None
    heartbeat_interval_sec: int | None = Field(default=None, ge=60, le=86400)
    scan_interval_sec: int | None = Field(default=None, ge=300, le=7 * 86400)
    wu_online_scan: bool | None = None


@router.get("")
def list_tenants(cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    if not cu.is_platform_admin:
        return [tenant_out(cu.user.tenant)] if cu.user.tenant else []
    set_bypass(db)  # platform overview across companies
    tenants = db.scalars(select(Tenant).order_by(Tenant.name)).all()
    counts = dict(db.execute(select(Asset.tenant_id, func.count()).group_by(Asset.tenant_id)).all())
    return [tenant_out(t, counts.get(t.id, 0)) for t in tenants]


@router.post("", status_code=201)
def create_tenant(body: TenantCreate, request: Request, cu: CurrentUser = Depends(require_platform_admin),
                  db: Session = Depends(get_db)):
    name = body.name.strip()
    set_bypass(db)
    if db.scalar(select(Tenant).where(func.lower(Tenant.name) == name.lower())):
        raise HTTPException(409, "A company with this name already exists")
    t = Tenant(name=name, wu_online_scan=settings.wu_online_scan)
    db.add(t)
    db.flush()
    audit(db, "tenant.created", tenant_id=t.id, user=cu.user, target_type="tenant", target_id=t.id,
          ip=client_ip(request), details={"name": name})
    db.commit()
    return tenant_out(t, 0)


@router.get("/{tenant_id}")
def get_tenant(ctx: TenantCtx = Depends(tenant_ctx)):
    return tenant_out(ctx.tenant)


@router.patch("/{tenant_id}")
def update_tenant(body: TenantUpdate, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    changes = body.model_dump(exclude_unset=True)
    if ("name" in changes or "is_active" in changes) and not ctx.cu.is_platform_admin:
        raise HTTPException(403, "Only a platform admin can rename or disable a company")
    ctx.require("company_admin")
    if "name" in changes:
        changes["name"] = changes["name"].strip()
        dup = ctx.db.scalar(select(Tenant).where(func.lower(Tenant.name) == changes["name"].lower(), Tenant.id != ctx.id))
        if dup:
            raise HTTPException(409, "A company with this name already exists")
    for k, v in changes.items():
        setattr(ctx.tenant, k, v)
    audit(ctx.db, "tenant.updated", tenant_id=ctx.id, user=ctx.cu.user, target_type="tenant", target_id=ctx.id,
          ip=client_ip(request), details=changes)
    ctx.db.commit()
    return tenant_out(ctx.tenant)


@router.get("/{tenant_id}/summary")
def summary(ctx: TenantCtx = Depends(tenant_ctx)):
    db, tid = ctx.db, ctx.id
    now = utcnow()
    cutoff = now - timedelta(days=settings.stale_agent_days)

    def count(*where) -> int:
        return db.scalar(select(func.count()).select_from(Asset).where(Asset.tenant_id == tid, *where)) or 0

    online_assets = select(Agent.asset_id).where(
        Agent.tenant_id == tid, Agent.status == "active", Agent.last_seen_at >= cutoff
    )
    total = count()
    sev_rows = db.execute(
        select(Finding.severity, func.count())
        .where(Finding.tenant_id == tid, Finding.status == "open")
        .group_by(Finding.severity)
    ).all()
    top_missing = db.execute(
        select(AssetMissingUpdate.kb, AssetMissingUpdate.title, AssetMissingUpdate.msrc_severity,
               func.count(func.distinct(AssetMissingUpdate.asset_id)).label("hosts"))
        .where(AssetMissingUpdate.tenant_id == tid, AssetMissingUpdate.is_required.is_(True))
        .group_by(AssetMissingUpdate.kb, AssetMissingUpdate.title, AssetMissingUpdate.msrc_severity)
        .order_by(func.count(func.distinct(AssetMissingUpdate.asset_id)).desc())
        .limit(8)
    ).all()
    os_rows = db.execute(
        select(Asset.os_name, Asset.is_eol, func.count())
        .where(Asset.tenant_id == tid)
        .group_by(Asset.os_name, Asset.is_eol)
        .order_by(func.count().desc())
        .limit(10)
    ).all()
    fixed = db.execute(
        select(Finding.first_seen_at, Finding.fixed_at).where(
            Finding.tenant_id == tid, Finding.status == "fixed", Finding.fixed_at >= now - timedelta(days=90)
        ).limit(5000)
    ).all()
    mttr_days = (
        round(sum((f - s).total_seconds() for s, f in fixed) / len(fixed) / 86400, 1) if fixed else None
    )
    oldest_open = db.scalar(
        select(func.min(Finding.first_seen_at)).where(Finding.tenant_id == tid, Finding.status == "open")
    )
    return {
        "assets_total": total,
        "assets_online": count(Asset.id.in_(online_assets)),
        "assets_stale": count(Asset.id.not_in(online_assets)),
        "assets_missing_required": count(Asset.missing_required > 0),
        "assets_missing_critical": count(Asset.missing_critical > 0),
        "assets_reboot_pending": count(Asset.reboot_pending.is_(True)),
        "assets_eol": count(Asset.is_eol.is_(True)),
        "assets_wu_failing": count(Asset.wu_last_scan_status.not_in(["ok", ""])),
        "assets_never_scanned": count(Asset.last_inventory_at.is_(None)),
        "assets_compliant": count(
            Asset.missing_required == 0, Asset.is_eol.is_(False), Asset.wu_last_scan_status == "ok",
            Asset.msrc_status != "behind",
        ),
        "assets_behind_build": count(Asset.msrc_status == "behind"),
        "assets_build_unexplained": count(Asset.msrc_status == "behind", Asset.msrc_reason.not_in(["consistent", ""])),
        "assets_exploited_cves": count(Asset.msrc_exploited > 0),
        "open_findings": {sev: n for sev, n in sev_rows},
        "fixed_last_30d": db.scalar(
            select(func.count()).select_from(Finding).where(
                Finding.tenant_id == tid, Finding.status == "fixed", Finding.fixed_at >= now - timedelta(days=30)
            )
        ) or 0,
        "mttr_days_90d": mttr_days,
        "oldest_open_finding_at": iso(oldest_open),
        "top_missing_updates": [
            {"kb": kb, "title": title, "severity": sev, "hosts": hosts} for kb, title, sev, hosts in top_missing
        ],
        "os_breakdown": [{"os_name": n or "Unknown", "is_eol": e, "count": c} for n, e, c in os_rows],
        "stale_after_days": settings.stale_agent_days,
    }
