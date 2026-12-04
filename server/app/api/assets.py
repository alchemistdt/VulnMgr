from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import settings
from ..db import set_tenant, utcnow
from ..services import msrc
from ..deps import TenantCtx, client_ip, tenant_ctx
from ..models import Agent, Asset, AssetInstalledUpdate, AssetMissingUpdate, AssetSoftware, Finding, InventoryReport
from .serializers import asset_detail, asset_summary, finding_out, iso, missing_update_out, software_out

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/assets", tags=["assets"])

SORTS = {
    "hostname": (Asset.hostname.asc(),),
    "-missing": (Asset.missing_critical.desc(), Asset.missing_required.desc(), Asset.hostname.asc()),
    "os": (Asset.os_name.asc(), Asset.hostname.asc()),
    "-last_inventory": (Asset.last_inventory_at.desc(),),
    "-criticality": (Asset.criticality.desc(), Asset.hostname.asc()),
}


class AssetUpdate(BaseModel):
    criticality: int | None = Field(default=None, ge=1, le=4)
    tags: list[str] | None = Field(default=None, max_length=30)
    notes: str | None = Field(default=None, max_length=5000)


def _get_asset(ctx: TenantCtx, asset_id: uuid.UUID) -> Asset:
    a = ctx.db.get(Asset, asset_id)
    if a is None or a.tenant_id != ctx.id:
        raise HTTPException(404, "Asset not found")
    return a


def _active_agents(db: Session, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, Agent]:
    if not asset_ids:
        return {}
    out: dict[uuid.UUID, Agent] = {}
    rows = db.scalars(select(Agent).where(Agent.asset_id.in_(asset_ids)).order_by(Agent.enrolled_at.asc()))
    for ag in rows:
        cur = out.get(ag.asset_id)
        if cur is None or ag.status == "active" or cur.status != "active":
            out[ag.asset_id] = ag
    return out


@router.get("")
def list_assets(
    ctx: TenantCtx = Depends(tenant_ctx),
    q: str = Query("", max_length=200),
    filter: str = Query("", max_length=32),
    sort: str = Query("-missing", max_length=32),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    db, tid = ctx.db, ctx.id
    stmt = select(Asset).where(Asset.tenant_id == tid)
    if q.strip():
        term = q.strip().lower()
        stmt = stmt.where(
            or_(
                func.lower(Asset.hostname).contains(term, autoescape=True),
                func.lower(Asset.fqdn).contains(term, autoescape=True),
                func.lower(Asset.os_name).contains(term, autoescape=True),
            )
        )
    cutoff = utcnow() - timedelta(days=settings.stale_agent_days)
    online = select(Agent.asset_id).where(Agent.tenant_id == tid, Agent.status == "active", Agent.last_seen_at >= cutoff)
    filters = {
        "missing": Asset.missing_required > 0,
        "critical": Asset.missing_critical > 0,
        "reboot": Asset.reboot_pending.is_(True),
        "eol": Asset.is_eol.is_(True),
        "wu_error": Asset.wu_last_scan_status.not_in(["ok", ""]),
        "stale": Asset.id.not_in(online),
        "behind": Asset.msrc_status == "behind",
        "exploited": Asset.msrc_exploited > 0,
        "compliant": (Asset.missing_required == 0) & Asset.is_eol.is_(False) & (Asset.wu_last_scan_status == "ok")
                     & (Asset.msrc_status != "behind"),
    }
    if filter:
        if filter not in filters:
            raise HTTPException(400, "Unknown filter")
        stmt = stmt.where(filters[filter])
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(*SORTS.get(sort, SORTS["-missing"])).limit(limit).offset(offset)).all()
    agents = _active_agents(db, [a.id for a in rows])
    return {"total": total, "items": [asset_summary(a, agents.get(a.id)) for a in rows]}


@router.get("/{asset_id}")
def get_asset(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx)):
    a = _get_asset(ctx, asset_id)
    agents = ctx.db.scalars(select(Agent).where(Agent.asset_id == a.id).order_by(Agent.enrolled_at.desc())).all()
    return asset_detail(a, list(agents))


@router.patch("/{asset_id}")
def update_asset(asset_id: uuid.UUID, body: AssetUpdate, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("analyst")
    a = _get_asset(ctx, asset_id)
    changes = body.model_dump(exclude_unset=True)
    if "tags" in changes and changes["tags"] is not None:
        changes["tags"] = sorted({t.strip()[:50] for t in changes["tags"] if t.strip()})
    for k, v in changes.items():
        setattr(a, k, v)
    audit(ctx.db, "asset.updated", tenant_id=ctx.id, user=ctx.cu.user, target_type="asset", target_id=a.id,
          ip=client_ip(request), details={"hostname": a.hostname, **changes})
    ctx.db.commit()
    return {"ok": True}


@router.delete("/{asset_id}")
def delete_asset(asset_id: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("company_admin")
    a = _get_asset(ctx, asset_id)
    audit(ctx.db, "asset.deleted", tenant_id=ctx.id, user=ctx.cu.user, target_type="asset", target_id=a.id,
          ip=client_ip(request), details={"hostname": a.hostname})
    ctx.db.delete(a)  # cascades: agents (credentials gone), findings, inventory
    ctx.db.commit()
    return {"ok": True}


@router.post("/{asset_id}/scan")
def request_scan(asset_id: uuid.UUID, request: Request, ctx: TenantCtx = Depends(tenant_ctx)):
    ctx.require("analyst")
    a = _get_asset(ctx, asset_id)
    agent = ctx.db.scalar(select(Agent).where(Agent.asset_id == a.id, Agent.status == "active"))
    if agent is None:
        raise HTTPException(409, "This asset has no active agent")
    agent.scan_requested = True
    audit(ctx.db, "asset.scan_requested", tenant_id=ctx.id, user=ctx.cu.user, target_type="asset", target_id=a.id,
          ip=client_ip(request), details={"hostname": a.hostname})
    ctx.db.commit()
    return {"ok": True, "message": "The agent will scan after its next heartbeat."}


@router.get("/{asset_id}/missing-updates")
def missing_updates(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx)):
    a = _get_asset(ctx, asset_id)
    rows = ctx.db.scalars(
        select(AssetMissingUpdate).where(AssetMissingUpdate.asset_id == a.id)
        .order_by(AssetMissingUpdate.is_required.desc(), AssetMissingUpdate.released_at.desc())
    ).all()
    return [missing_update_out(r) for r in rows]


@router.get("/{asset_id}/installed-updates")
def installed_updates(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx)):
    a = _get_asset(ctx, asset_id)
    rows = ctx.db.scalars(
        select(AssetInstalledUpdate).where(AssetInstalledUpdate.asset_id == a.id)
        .order_by(AssetInstalledUpdate.installed_at.desc())
    ).all()
    return [
        {"kb": r.kb, "title": r.title, "installed_at": iso(r.installed_at), "source": r.source,
         "result": r.result, "description": r.description}
        for r in rows
    ]


@router.get("/{asset_id}/software")
def software(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx), q: str = Query("", max_length=200)):
    a = _get_asset(ctx, asset_id)
    stmt = select(AssetSoftware).where(AssetSoftware.asset_id == a.id)
    if q.strip():
        stmt = stmt.where(func.lower(AssetSoftware.name).contains(q.strip().lower(), autoescape=True))
    return [software_out(s) for s in ctx.db.scalars(stmt.order_by(func.lower(AssetSoftware.name))).all()]


@router.get("/{asset_id}/findings")
def findings(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx), status: str = Query("", max_length=16)):
    a = _get_asset(ctx, asset_id)
    stmt = select(Finding).where(Finding.asset_id == a.id)
    if status:
        stmt = stmt.where(Finding.status == status)
    return [finding_out(f) for f in ctx.db.scalars(stmt.order_by(Finding.first_seen_at.desc())).all()]


@router.get("/{asset_id}/cves")
def open_cves(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx)):
    """CVEs fixed by Microsoft in builds newer than this host's exact build."""
    a = _get_asset(ctx, asset_id)
    check, missing = msrc.open_fixes(ctx.db, a)
    set_tenant(ctx.db, ctx.id)  # open_fixes reads global data in bypass mode; return to this company
    by_cve: dict[str, dict] = {}
    for f in missing:
        row = by_cve.get(f.cve)
        if row is None:
            by_cve[f.cve] = row = {"cve": f.cve, "title": f.title, "severity": f.severity, "cvss": f.cvss,
                                   "exploited": f.exploited, "publicly_disclosed": f.publicly_disclosed,
                                   "kb": f.kb, "fixed_build": f.fixed_build, "release_date": iso(f.release_date)}
        elif msrc.SEVERITY_RANK.get(f.severity, 0) > msrc.SEVERITY_RANK.get(row["severity"], 0):
            row["severity"] = f.severity
        if f.cvss is not None and (row["cvss"] is None or f.cvss > row["cvss"]):
            row["cvss"] = f.cvss
    rows = sorted(by_cve.values(), key=lambda r: (not r["exploited"], -msrc.SEVERITY_RANK.get(r["severity"], 0),
                                                  -(r["cvss"] or 0), r["cve"]))
    return {"status": check.status, "host_version": check.host_version, "items": rows}


@router.get("/{asset_id}/reports")
def reports(asset_id: uuid.UUID, ctx: TenantCtx = Depends(tenant_ctx)):
    a = _get_asset(ctx, asset_id)
    rows = ctx.db.execute(
        select(InventoryReport.id, InventoryReport.received_at, InventoryReport.collected_at,
               InventoryReport.status, InventoryReport.wu_status, InventoryReport.size_compressed,
               InventoryReport.size_raw, InventoryReport.processing_ms, InventoryReport.scan_duration_ms,
               InventoryReport.error)
        .where(InventoryReport.asset_id == a.id)
        .order_by(InventoryReport.received_at.desc())
    ).all()
    return [
        {"id": str(r.id), "received_at": iso(r.received_at), "collected_at": iso(r.collected_at),
         "status": r.status, "wu_status": r.wu_status, "size_compressed": r.size_compressed,
         "size_raw": r.size_raw, "processing_ms": r.processing_ms, "scan_duration_ms": r.scan_duration_ms,
         "error": r.error}
        for r in rows
    ]
