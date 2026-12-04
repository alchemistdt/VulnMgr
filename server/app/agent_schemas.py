"""Pydantic models for the agent wire protocol (docs/AGENT_PROTOCOL.md, schema v1).

Agents are untrusted input: every string is length-capped and every list is bounded.
Strings are stored as data and rendered by React (auto-escaped), never as HTML.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field


def _none_to_list(v: Any) -> Any:
    return [] if v is None else v


def _none_to_str(v: Any) -> Any:
    return "" if v is None else v


def _zero_time_to_none(v: Any) -> Any:
    if isinstance(v, str) and v.startswith("0001-01-01"):
        return None
    return v


def _to_naive_utc(v: datetime | None) -> datetime | None:
    # The database stores naive UTC everywhere.
    if v is not None and v.tzinfo is not None:
        return v.astimezone(timezone.utc).replace(tzinfo=None)
    return v


S = Annotated[str, BeforeValidator(_none_to_str), Field(max_length=2000)]
ShortS = Annotated[str, BeforeValidator(_none_to_str), Field(max_length=300)]
DT = Annotated[datetime | None, BeforeValidator(_zero_time_to_none), AfterValidator(_to_naive_utc)]
ReqDT = Annotated[datetime, AfterValidator(_to_naive_utc)]


def L(item: Any, max_len: int):  # noqa: N802 - bounded list helper
    return Annotated[list[item], BeforeValidator(_none_to_list), Field(max_length=max_len)]


class _M(BaseModel):
    model_config = ConfigDict(extra="ignore")


# --- enroll / heartbeat ---------------------------------------------------------

class EnrollHost(_M):
    hostname: ShortS = ""
    domain: ShortS = ""
    machine_guid: ShortS = ""
    smbios_uuid: ShortS = ""
    os_caption: ShortS = ""
    os_build: ShortS = ""


class EnrollIn(_M):
    enrollment_key: str = Field(max_length=200)
    public_key: str = Field(max_length=100)
    agent_version: ShortS = ""
    agent_build: ShortS = ""
    host: EnrollHost = EnrollHost()


class HeartbeatIn(_M):
    agent_version: ShortS = ""
    agent_build: ShortS = ""
    uptime_sec: int | None = None
    last_scan_at: DT = None
    last_scan_status: ShortS = ""
    queued_reports: int = 0


# --- inventory --------------------------------------------------------------------

class NetIf(_M):
    name: ShortS = ""
    mac: ShortS = ""
    ips: L(ShortS, 64) = []


class HostInfo(_M):
    hostname: ShortS = ""
    domain: ShortS = ""
    fqdn: ShortS = ""
    part_of_domain: bool = False
    domain_role: int = 0
    manufacturer: ShortS = ""
    model: ShortS = ""
    serial: ShortS = ""
    smbios_uuid: ShortS = ""
    machine_guid: ShortS = ""
    last_boot_at: DT = None
    uptime_sec: int = 0
    interfaces: L(NetIf, 64) = []


class OSInfo(_M):
    product_name: ShortS = ""
    caption: ShortS = ""
    edition_id: ShortS = ""
    display_version: ShortS = ""
    release_id: ShortS = ""
    current_version: ShortS = ""
    current_build: ShortS = ""
    build_number: int = 0
    ubr: int = 0
    csd_version: ShortS = ""
    installation_type: ShortS = ""
    arch: ShortS = ""
    install_date: DT = None
    kernel_version: ShortS = ""


class RebootInfo(_M):
    pending: bool = False
    reasons: L(ShortS, 16) = []


class Category(_M):
    id: ShortS = ""
    name: ShortS = ""
    type: ShortS = ""


class MissingUpdate(_M):
    update_id: ShortS = ""
    revision: int = 0
    title: S = ""
    kbs: L(ShortS, 32) = []
    cves: L(ShortS, 2000) = []
    msrc_severity: ShortS = ""
    categories: L(Category, 64) = []
    type: int = 1
    browse_only: bool = False
    is_hidden: bool = False
    is_mandatory: bool = False
    is_downloaded: bool = False
    reboot_required: bool = False
    released_at: DT = None
    support_url: S = ""


class WUScan(_M):
    source: ShortS = ""
    status: ShortS = ""
    error: S = ""
    started_at: DT = None
    duration_ms: int = 0
    result_code: int = 0
    updates: L(MissingUpdate, 2000) = []


class WUInfo(_M):
    service_start_type: ShortS = ""
    wsus_server: ShortS = ""
    use_wu_server: bool = False
    target_group: ShortS = ""
    no_auto_update: bool = False
    au_options: int = 0
    do_not_connect_to_wu_internet: bool = False
    defer_quality_days: int = 0
    defer_feature_days: int = 0
    scans: L(WUScan, 8) = []


class InstalledUpdate(_M):
    kb: ShortS = ""
    title: S = ""
    installed_at: DT = None
    source: ShortS = ""
    result: ShortS = ""
    update_id: ShortS = ""
    description: ShortS = ""


class Software(_M):
    name: S = ""
    version: ShortS = ""
    publisher: S = ""
    install_date: ShortS = ""
    install_location: S = ""
    scope: ShortS = "machine"
    user_sid: ShortS = ""
    user_name: ShortS = ""
    arch: ShortS = ""
    source: ShortS = "registry"
    product_code: ShortS = ""
    extra: dict[str, S] | None = None


class CollectorError(_M):
    collector: ShortS = ""
    error: S = ""


class InventoryIn(_M):
    schema_: int = Field(alias="schema")
    agent_version: ShortS = ""
    agent_build: ShortS = ""
    collected_at: ReqDT
    duration_ms: int = 0
    host: HostInfo = HostInfo()
    os: OSInfo = OSInfo()
    reboot: RebootInfo = RebootInfo()
    windows_update: WUInfo = WUInfo()
    installed_updates: L(InstalledUpdate, 5000) = []
    software: L(Software, 10000) = []
    errors: L(CollectorError, 200) = []
