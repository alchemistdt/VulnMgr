"""JSON shapes returned to the panel."""
from __future__ import annotations

from datetime import date, datetime, timedelta

from ..config import settings
from ..db import utcnow
from ..models import Agent, Asset, AssetMissingUpdate, AssetSoftware, EnrollmentKey, Finding, Tenant, User


def iso(v: datetime | date | None) -> str | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.isoformat(timespec="seconds") + "Z"
    return v.isoformat()


def agent_online(agent: Agent | None) -> bool:
    if agent is None or agent.status != "active" or agent.last_seen_at is None:
        return False
    return utcnow() - agent.last_seen_at < timedelta(days=settings.stale_agent_days)


def agent_out(a: Agent | None) -> dict | None:
    if a is None:
        return None
    return {
        "id": str(a.id),
        "asset_id": str(a.asset_id),
        "status": a.status,
        "version": a.agent_version,
        "build": a.agent_build,
        "enrolled_at": iso(a.enrolled_at),
        "last_seen_at": iso(a.last_seen_at),
        "last_ip": a.last_ip,
        "last_scan_at": iso(a.last_scan_at),
        "last_scan_status": a.last_scan_status,
        "queued_reports": a.queued_reports,
        "scan_requested": a.scan_requested,
        "online": agent_online(a),
    }


def asset_summary(a: Asset, agent: Agent | None) -> dict:
    return {
        "id": str(a.id),
        "hostname": a.hostname,
        "fqdn": a.fqdn,
        "domain": a.domain,
        "os_name": a.os_name,
        "os_version": a.os_version,
        "is_eol": a.is_eol,
        "eol_date": iso(a.eol_date),
        "missing_required": a.missing_required,
        "missing_critical": a.missing_critical,
        "missing_total": a.missing_total,
        "software_count": a.software_count,
        "reboot_pending": a.reboot_pending,
        "wu_last_scan_status": a.wu_last_scan_status,
        "wu_last_success_at": iso(a.wu_last_success_at),
        "last_inventory_at": iso(a.last_inventory_at),
        "criticality": a.criticality,
        "tags": a.tags or [],
        "ip_addresses": a.ip_addresses or [],
        "agent": agent_out(agent),
        "msrc_status": a.msrc_status,
        "msrc_reason": a.msrc_reason,
        "msrc_open_cves": a.msrc_open_cves,
        "msrc_exploited": a.msrc_exploited,
        "msrc_latest_kb": (a.msrc or {}).get("latest_kb", ""),
        "msrc_updates_behind": (a.msrc or {}).get("updates_behind", 0),
    }


def asset_detail(a: Asset, agents: list[Agent]) -> dict:
    active = next((x for x in agents if x.status == "active"), agents[0] if agents else None)
    d = asset_summary(a, active)
    d.update(
        {
            "part_of_domain": a.part_of_domain,
            "os_caption": a.os_caption,
            "os_edition": a.os_edition,
            "os_display_version": a.os_display_version,
            "os_build": a.os_build,
            "os_ubr": a.os_ubr,
            "os_install_type": a.os_install_type,
            "os_arch": a.os_arch,
            "os_install_date": iso(a.os_install_date),
            "os_product": a.os_product,
            "eol_note": a.eol_note,
            "manufacturer": a.manufacturer,
            "model": a.model,
            "serial": a.serial,
            "interfaces": a.interfaces or [],
            "last_boot_at": iso(a.last_boot_at),
            "reboot_reasons": a.reboot_reasons or [],
            "wu_source": a.wu_source,
            "wu_server": a.wu_server,
            "wu_config": a.wu_config or {},
            "wu_last_scan_at": iso(a.wu_last_scan_at),
            "wu_last_error": a.wu_last_error,
            "notes": a.notes,
            "first_seen_at": iso(a.first_seen_at),
            "agents": [agent_out(x) for x in agents],
            "os_kernel_version": a.os_kernel_version,
            "msrc": a.msrc or {},
        }
    )
    return d


def missing_update_out(m: AssetMissingUpdate) -> dict:
    return {
        "id": str(m.id),
        "update_id": m.update_id,
        "kb": m.kb,
        "title": m.title,
        "classification": m.classification,
        "msrc_severity": m.msrc_severity,
        "is_security": m.is_security,
        "is_required": m.is_required,
        "browse_only": m.browse_only,
        "is_hidden": m.is_hidden,
        "is_downloaded": m.is_downloaded,
        "reboot_required": m.reboot_required,
        "released_at": iso(m.released_at),
        "cves": m.cves or [],
        "products": m.products or [],
        "sources": m.sources or [],
        "support_url": m.support_url,
        "first_seen_at": iso(m.first_seen_at),
    }


def software_out(s: AssetSoftware) -> dict:
    return {
        "id": str(s.id),
        "name": s.name,
        "version": s.version,
        "publisher": s.publisher,
        "install_date": s.install_date,
        "install_location": s.install_location,
        "scope": s.scope,
        "user_name": s.user_name or s.user_sid,
        "arch": s.arch,
        "source": s.source,
        "product_code": s.product_code,
        "extra": s.extra or {},
        "first_seen_at": iso(s.first_seen_at),
    }


def finding_out(f: Finding) -> dict:
    return {
        "id": str(f.id),
        "asset_id": str(f.asset_id),
        "type": f.type,
        "key": f.key,
        "title": f.title,
        "severity": f.severity,
        "status": f.status,
        "first_seen_at": iso(f.first_seen_at),
        "last_seen_at": iso(f.last_seen_at),
        "fixed_at": iso(f.fixed_at),
        "reopened_count": f.reopened_count,
        "details": f.details or {},
        "age_days": ((f.fixed_at or utcnow()) - f.first_seen_at).days,
    }


def tenant_out(t: Tenant, asset_count: int | None = None) -> dict:
    return {
        "id": str(t.id),
        "name": t.name,
        "is_active": t.is_active,
        "created_at": iso(t.created_at),
        "heartbeat_interval_sec": t.heartbeat_interval_sec or settings.heartbeat_interval_sec,
        "scan_interval_sec": t.scan_interval_sec or settings.scan_interval_sec,
        "wu_online_scan": t.wu_online_scan,
        "asset_count": asset_count,
    }


def enrollment_key_out(k: EnrollmentKey) -> dict:
    now = utcnow()
    status = "active"
    if k.revoked_at:
        status = "revoked"
    elif k.expires_at and k.expires_at <= now:
        status = "expired"
    elif k.max_agents is not None and k.use_count >= k.max_agents:
        status = "exhausted"
    return {
        "id": str(k.id),
        "name": k.name,
        "key_prefix": f"vmk_{k.key_id}_…",
        "status": status,
        "created_at": iso(k.created_at),
        "expires_at": iso(k.expires_at),
        "revoked_at": iso(k.revoked_at),
        "max_agents": k.max_agents,
        "use_count": k.use_count,
        "last_used_at": iso(k.last_used_at),
        "is_default": k.is_default,
    }


def user_out(u: User) -> dict:
    return {
        "id": str(u.id),
        "email": u.email,
        "name": u.name,
        "role": u.role,
        "is_active": u.is_active,
        "mfa_enabled": u.totp_enabled,
        "created_at": iso(u.created_at),
        "last_login_at": iso(u.last_login_at),
        "locked": bool(u.locked_until and u.locked_until > utcnow()),
    }
