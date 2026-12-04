"""Fleet-wide views: which KBs are missing where, and which software runs where."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from ..deps import TenantCtx, tenant_ctx
from ..models import Asset, AssetMissingUpdate, AssetSoftware
from ..services.ingest import SEVERITY_RANK
from .serializers import iso

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["fleet"])


@router.get("/updates")
def missing_updates(ctx: TenantCtx = Depends(tenant_ctx), required_only: bool = True, q: str = Query("", max_length=200)):
    m = AssetMissingUpdate
    stmt = (
        select(m.kb, m.title, m.classification, m.msrc_severity, m.is_required,
               func.count(func.distinct(m.asset_id)), func.min(m.released_at), func.min(m.first_seen_at))
        .where(m.tenant_id == ctx.id)
        .group_by(m.kb, m.title, m.classification, m.msrc_severity, m.is_required)
    )
    if required_only:
        stmt = stmt.where(m.is_required.is_(True))
    if q.strip():
        term = q.strip().lower()
        stmt = stmt.where(func.lower(m.title).contains(term, autoescape=True) | func.lower(m.kb).contains(term, autoescape=True))
    rows = [
        {"kb": kb, "title": title, "classification": cls, "severity": sev or "unspecified", "is_required": req,
         "hosts": hosts, "released_at": iso(rel), "first_seen_at": iso(first)}
        for kb, title, cls, sev, req, hosts, rel, first in ctx.db.execute(stmt).all()
    ]
    rows.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), -r["hosts"], r["title"]))
    return rows


@router.get("/updates/assets")
def assets_missing_update(ctx: TenantCtx = Depends(tenant_ctx), kb: str = Query("", max_length=16),
                          title: str = Query("", max_length=2000)):
    m = AssetMissingUpdate
    stmt = select(Asset, m.first_seen_at).join(m, m.asset_id == Asset.id).where(Asset.tenant_id == ctx.id)
    stmt = stmt.where(m.kb == kb) if kb else stmt.where(m.title == title)
    seen, out = set(), []
    for a, first in ctx.db.execute(stmt.order_by(Asset.hostname)).all():
        if a.id in seen:
            continue
        seen.add(a.id)
        out.append({"id": str(a.id), "hostname": a.hostname, "os_name": a.os_name, "os_version": a.os_version,
                    "reboot_pending": a.reboot_pending, "missing_since": iso(first), "criticality": a.criticality})
    return out


@router.get("/software")
def software(ctx: TenantCtx = Depends(tenant_ctx), q: str = Query("", max_length=200),
             limit: int = Query(200, ge=1, le=2000)):
    s = AssetSoftware
    stmt = (
        select(s.name, func.max(s.publisher), func.count(func.distinct(s.asset_id)), func.count(func.distinct(s.version)))
        .where(s.tenant_id == ctx.id)
        .group_by(s.name)
    )
    if q.strip():
        stmt = stmt.where(func.lower(s.name).contains(q.strip().lower(), autoescape=True))
    stmt = stmt.order_by(func.count(func.distinct(s.asset_id)).desc(), s.name).limit(limit)
    return [{"name": n, "publisher": p, "hosts": h, "versions": v} for n, p, h, v in ctx.db.execute(stmt).all()]


@router.get("/software/versions")
def software_versions(ctx: TenantCtx = Depends(tenant_ctx), name: str = Query(..., max_length=500)):
    s = AssetSoftware
    rows = ctx.db.execute(
        select(s.version, func.count(func.distinct(s.asset_id)))
        .where(s.tenant_id == ctx.id, s.name == name)
        .group_by(s.version)
        .order_by(func.count(func.distinct(s.asset_id)).desc())
    ).all()
    hosts = ctx.db.execute(
        select(Asset.id, Asset.hostname, s.version, s.scope, s.user_name)
        .join(s, s.asset_id == Asset.id)
        .where(Asset.tenant_id == ctx.id, s.name == name)
        .order_by(Asset.hostname)
        .limit(1000)
    ).all()
    return {
        "name": name,
        "versions": [{"version": v, "hosts": h} for v, h in rows],
        "installs": [{"asset_id": str(i), "hostname": hn, "version": v, "scope": sc, "user_name": un}
                     for i, hn, v, sc, un in hosts],
    }
