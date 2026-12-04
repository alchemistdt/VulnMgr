"""Turns an agent inventory report into asset state and findings."""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..agent_schemas import InventoryIn, MissingUpdate
from ..models import Agent, Asset, AssetInstalledUpdate, AssetMissingUpdate, AssetSoftware, Finding
from . import msrc, oslifecycle

# Windows Update classification GUIDs. Names are localized on non-English Windows; GUIDs are not.
SECURITY_UPDATES = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
CRITICAL_UPDATES = "e6cf1350-c01b-414d-a61f-263d14d133b4"
CLASSIFICATIONS = {
    SECURITY_UPDATES: "Security Updates",
    CRITICAL_UPDATES: "Critical Updates",
    "e0789628-ce08-4437-be74-2495b842f43b": "Definition Updates",
    "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": "Updates",
    "28bc880e-0592-4cbf-8f95-c79b17911d5f": "Update Rollups",
    "b54e7d24-7add-428f-8b75-90a396fa584f": "Feature Packs",
    "68c5b0a3-d1a6-4553-ae49-01d3a7827828": "Service Packs",
    "b4832bd8-e735-4761-8daf-37f882276dab": "Tools",
    "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": "Drivers",
    "3689bdc8-b205-4af4-8d4a-a63924c5e9d5": "Upgrades",
}
_NAME_TO_ID = {v.lower(): k for k, v in CLASSIFICATIONS.items()}
REQUIRED = {SECURITY_UPDATES, CRITICAL_UPDATES}
SEVERITY_RANK = {"critical": 4, "important": 3, "moderate": 2, "low": 1, "unspecified": 0}
PATCH_REBOOT_REASONS = {"cbs", "windows_update"}


def classify(u: MissingUpdate) -> tuple[str, str]:
    for c in u.categories:
        if c.type == "UpdateClassification":
            cid = (c.id or "").lower()
            if cid in CLASSIFICATIONS:
                return cid, CLASSIFICATIONS[cid]
            if c.name.lower() in _NAME_TO_ID:
                cid = _NAME_TO_ID[c.name.lower()]
                return cid, CLASSIFICATIONS[cid]
            return cid, c.name
    return "", ""


def norm_severity(s: str) -> str:
    s = (s or "").strip().lower()
    return s if s in SEVERITY_RANK else ""


def process(db: Session, agent: Agent, asset: Asset, inv: InventoryIn, now: datetime) -> dict:
    """Apply one inventory to the asset. Returns a small summary for the report record."""
    _apply_host(asset, inv)
    summary = {"wu_status": _apply_windows_update(db, asset, inv, now)}
    _apply_installed_updates(db, asset, inv)
    _apply_software(db, asset, inv, now)
    # Independent check of the exact build against Microsoft's published fixes.
    msrc.evaluate_asset(db, asset)

    agent.last_scan_at = inv.collected_at
    agent.last_scan_status = summary["wu_status"]
    agent.agent_version = inv.agent_version or agent.agent_version
    agent.agent_build = inv.agent_build or agent.agent_build
    asset.last_inventory_at = inv.collected_at
    return summary


def _apply_host(asset: Asset, inv: InventoryIn) -> None:
    h, o = inv.host, inv.os
    asset.hostname = h.hostname or asset.hostname
    asset.domain = h.domain
    asset.fqdn = h.fqdn
    asset.part_of_domain = h.part_of_domain
    asset.manufacturer, asset.model, asset.serial = h.manufacturer, h.model, h.serial
    asset.smbios_uuid = h.smbios_uuid or asset.smbios_uuid
    asset.machine_guid = h.machine_guid or asset.machine_guid
    asset.interfaces = [i.model_dump() for i in h.interfaces]
    asset.ip_addresses = sorted({ip for i in h.interfaces for ip in i.ips})
    asset.last_boot_at = h.last_boot_at

    asset.os_caption = o.caption or o.product_name
    asset.os_edition = o.edition_id
    asset.os_display_version = o.display_version or o.release_id
    asset.os_build = o.build_number or None
    asset.os_ubr = o.ubr or None
    major = "10.0" if o.build_number >= 10240 else (o.current_version or "")
    asset.os_version = f"{major}.{o.build_number}" + (f".{o.ubr}" if o.ubr else "")
    asset.os_install_type = o.installation_type
    asset.os_arch = o.arch
    asset.os_install_date = o.install_date
    asset.os_kernel_version = o.kernel_version[:32]

    lc = oslifecycle.evaluate(
        build=o.build_number,
        installation_type=o.installation_type,
        edition_id=o.edition_id,
        caption=o.caption,
        product_name=o.product_name,
        display_version=o.display_version,
        csd_version=o.csd_version,
    )
    asset.os_name, asset.os_product = lc.name, lc.product
    asset.eol_date, asset.is_eol, asset.eol_note = lc.eol_date, lc.is_eol, lc.note

    asset.reboot_reasons = list(inv.reboot.reasons)
    asset.reboot_pending = any(r in PATCH_REBOOT_REASONS for r in inv.reboot.reasons)


def _apply_windows_update(db: Session, asset: Asset, inv: InventoryIn, now: datetime) -> str:
    wu = inv.windows_update
    asset.wu_source = "wsus" if (wu.use_wu_server and wu.wsus_server) else "windows_update"
    asset.wu_server = wu.wsus_server
    asset.wu_config = wu.model_dump(exclude={"scans"}) | {
        "scan_results": [{"source": s.source, "status": s.status} for s in wu.scans]
    }
    asset.wu_last_scan_at = inv.collected_at

    ok_scans = [s for s in wu.scans if s.status == "ok"]
    failed = [s for s in wu.scans if s.status != "ok"]
    asset.wu_last_error = "; ".join(f"{s.source}: {s.status} {s.error}".strip() for s in failed)[:2000]
    if not ok_scans:
        # "Could not check" is not "patched": keep the previous missing list and open findings.
        status = failed[0].status if failed else "none"
        asset.wu_last_scan_status = status
        return status
    asset.wu_last_scan_status = "ok"
    asset.wu_last_success_at = inv.collected_at

    merged: dict[str, tuple[MissingUpdate, set[str]]] = {}
    for scan in ok_scans:
        for u in scan.updates:
            key = (u.update_id or f"title:{u.title}")[:300]
            if key in merged:
                merged[key][1].add(scan.source)
            else:
                merged[key] = (u, {scan.source})

    existing = {
        r.update_id: r
        for r in db.scalars(select(AssetMissingUpdate).where(AssetMissingUpdate.asset_id == asset.id))
    }
    rows: list[AssetMissingUpdate] = []
    for key, (u, sources) in merged.items():
        row = existing.pop(key, None)
        if row is None:
            row = AssetMissingUpdate(tenant_id=asset.tenant_id, asset_id=asset.id, update_id=key, first_seen_at=now)
            db.add(row)
        cid, cname = classify(u)
        sev = norm_severity(u.msrc_severity)
        row.kb = (u.kbs[0] if u.kbs else "")[:16]
        row.title = u.title
        row.classification, row.classification_id = cname, cid
        row.msrc_severity = sev
        row.is_security = cid == SECURITY_UPDATES or bool(u.cves) or bool(sev)
        # Required = what a patch SLA applies to. Optional previews, drivers, definitions excluded.
        row.is_required = cid in REQUIRED and not u.browse_only and u.type != 2
        row.browse_only = u.browse_only
        row.is_hidden = u.is_hidden
        row.is_downloaded = u.is_downloaded
        row.reboot_required = u.reboot_required
        row.released_at = u.released_at
        row.cves = list(u.cves)
        row.products = [c.name for c in u.categories if c.type == "Product"]
        row.sources = sorted(sources)
        row.support_url = u.support_url
        row.last_seen_at = now
        rows.append(row)
    for stale in existing.values():
        db.delete(stale)

    required = [r for r in rows if r.is_required]
    asset.missing_total = len(rows)
    asset.missing_required = len(required)
    asset.missing_critical = sum(1 for r in required if r.msrc_severity == "critical")
    _sync_findings(db, asset, required, now)
    return "ok"


def _sync_findings(db: Session, asset: Asset, required: Iterable[AssetMissingUpdate], now: datetime) -> None:
    current: dict[str, AssetMissingUpdate] = {}
    for r in required:
        key = f"kb:{r.kb}" if r.kb else f"wu:{r.update_id}"
        prev = current.get(key)
        if prev is None or SEVERITY_RANK.get(r.msrc_severity or "unspecified", 0) > SEVERITY_RANK.get(
            prev.msrc_severity or "unspecified", 0
        ):
            current[key] = r

    existing = {
        f.key: f
        for f in db.scalars(select(Finding).where(Finding.asset_id == asset.id, Finding.type == "missing_update"))
    }
    for key, r in current.items():
        f = existing.pop(key, None)
        if f is None:
            f = Finding(tenant_id=asset.tenant_id, asset_id=asset.id, type="missing_update", key=key,
                        first_seen_at=now, status="open", reopened_count=0)
            db.add(f)
        elif f.status == "fixed":
            f.status, f.fixed_at = "open", None
            f.reopened_count = (f.reopened_count or 0) + 1
        f.title = r.title
        f.severity = r.msrc_severity or "unspecified"
        f.last_seen_at = now
        f.details = {
            "kb": r.kb,
            "update_id": r.update_id,
            "classification": r.classification,
            "cves": r.cves[:50],
            "released_at": r.released_at.isoformat() if r.released_at else None,
        }
    for f in existing.values():
        if f.status in ("open", "risk_accepted"):
            f.status, f.fixed_at = "fixed", now


def _apply_installed_updates(db: Session, asset: Asset, inv: InventoryIn) -> None:
    db.execute(delete(AssetInstalledUpdate).where(AssetInstalledUpdate.asset_id == asset.id))
    latest: dict[tuple[str, str], object] = {}
    for u in inv.installed_updates:
        if u.source == "wu_history" and u.result not in ("succeeded", "succeeded_with_errors"):
            continue
        # Defender definitions install daily; keep only the latest entry per KB.
        key = (u.source, (u.kb or u.title)[:300])
        prev = latest.get(key)
        if prev is None or (u.installed_at and (prev.installed_at is None or u.installed_at > prev.installed_at)):
            latest[key] = u
    for u in latest.values():
        db.add(
            AssetInstalledUpdate(
                tenant_id=asset.tenant_id, asset_id=asset.id, kb=u.kb[:16], title=u.title,
                installed_at=u.installed_at, source=u.source[:16], result=u.result[:32],
                description=u.description[:100],
            )
        )


def _sw_key(source: str, name: str, version: str, scope: str, user_sid: str, arch: str) -> tuple:
    return (source, name.lower(), version, scope, user_sid, arch)


def _apply_software(db: Session, asset: Asset, inv: InventoryIn, now: datetime) -> None:
    existing = {
        _sw_key(s.source, s.name, s.version, s.scope, s.user_sid, s.arch): s
        for s in db.scalars(select(AssetSoftware).where(AssetSoftware.asset_id == asset.id))
    }
    count = 0
    for s in inv.software:
        if not s.name.strip():
            continue
        key = _sw_key(s.source, s.name[:500], s.version[:100], s.scope[:16], s.user_sid[:100], s.arch[:16])
        row = existing.pop(key, None)
        if row is None:
            row = AssetSoftware(
                tenant_id=asset.tenant_id, asset_id=asset.id, name=s.name[:500], version=s.version[:100],
                scope=s.scope[:16], user_sid=s.user_sid[:100], arch=s.arch[:16], source=s.source[:16],
                first_seen_at=now,
            )
            db.add(row)
        row.publisher = s.publisher[:500]
        row.install_date = s.install_date[:32]
        row.install_location = s.install_location
        row.user_name = s.user_name[:255]
        row.product_code = s.product_code[:40]
        row.extra = s.extra or {}
        row.last_seen_at = now
        count += 1
    for gone in existing.values():
        db.delete(gone)
    asset.software_count = count
