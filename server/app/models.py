from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from .db import utcnow

JSONType = JSON().with_variant(JSONB(), "postgresql")
BigIntPK = BigInteger().with_variant(Integer(), "sqlite")

# Tables that hold one company's data. Each gets a PostgreSQL RLS policy (see migrations).
TENANT_TABLES = (
    "enrollment_keys",
    "assets",
    "agents",
    "asset_missing_updates",
    "asset_installed_updates",
    "asset_software",
    "findings",
    "inventory_reports",
)

ROLES = ("viewer", "analyst", "company_admin", "platform_admin")


class Base(DeclarativeBase):
    pass


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _tenant_fk() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, ForeignKey("tenants.id", ondelete="CASCADE"), index=True)


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(200), unique=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    heartbeat_interval_sec: Mapped[int | None] = mapped_column(Integer)
    scan_interval_sec: Mapped[int | None] = mapped_column(Integer)
    wu_online_scan: Mapped[bool] = mapped_column(Boolean, default=True)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(320), unique=True)
    name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32))
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    tenant: Mapped[Tenant | None] = relationship()


class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(300), default="")

    user: Mapped[User] = relationship()


class EnrollmentKey(Base):
    __tablename__ = "enrollment_keys"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    key_id: Mapped[str] = mapped_column(String(16), unique=True)
    secret_hash: Mapped[str] = mapped_column(String(64))
    secret_enc: Mapped[str] = mapped_column(Text)  # Fernet, so the panel can stamp it into downloads
    name: Mapped[str] = mapped_column(String(200))
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    max_agents: Mapped[int | None] = mapped_column(Integer)
    use_count: Mapped[int] = mapped_column(Integer, default=0)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime)
    # The company's automatic key used by the PowerShell install script.
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    hostname: Mapped[str] = mapped_column(String(255), default="")
    domain: Mapped[str] = mapped_column(String(255), default="")
    fqdn: Mapped[str] = mapped_column(String(255), default="")
    part_of_domain: Mapped[bool] = mapped_column(Boolean, default=False)

    os_name: Mapped[str] = mapped_column(String(200), default="")  # friendly, e.g. "Windows 11 Pro 24H2"
    os_caption: Mapped[str] = mapped_column(String(200), default="")
    os_edition: Mapped[str] = mapped_column(String(64), default="")
    os_display_version: Mapped[str] = mapped_column(String(32), default="")
    os_build: Mapped[int | None] = mapped_column(Integer)
    os_ubr: Mapped[int | None] = mapped_column(Integer)
    os_version: Mapped[str] = mapped_column(String(64), default="")  # 10.0.19045.6466
    os_install_type: Mapped[str] = mapped_column(String(32), default="")
    os_arch: Mapped[str] = mapped_column(String(16), default="")
    os_install_date: Mapped[datetime | None] = mapped_column(DateTime)
    os_product: Mapped[str] = mapped_column(String(100), default="")  # lifecycle product line
    eol_date: Mapped[date | None] = mapped_column(Date)
    is_eol: Mapped[bool] = mapped_column(Boolean, default=False)
    eol_note: Mapped[str] = mapped_column(String(300), default="")

    manufacturer: Mapped[str] = mapped_column(String(200), default="")
    model: Mapped[str] = mapped_column(String(200), default="")
    serial: Mapped[str] = mapped_column(String(200), default="")
    smbios_uuid: Mapped[str] = mapped_column(String(64), default="", index=True)
    machine_guid: Mapped[str] = mapped_column(String(64), default="", index=True)
    ip_addresses: Mapped[list] = mapped_column(JSONType, default=list)
    interfaces: Mapped[list] = mapped_column(JSONType, default=list)
    last_boot_at: Mapped[datetime | None] = mapped_column(DateTime)

    reboot_pending: Mapped[bool] = mapped_column(Boolean, default=False)
    reboot_reasons: Mapped[list] = mapped_column(JSONType, default=list)

    wu_source: Mapped[str] = mapped_column(String(32), default="")  # wsus | windows_update
    wu_server: Mapped[str] = mapped_column(String(300), default="")
    wu_config: Mapped[dict] = mapped_column(JSONType, default=dict)
    wu_last_scan_at: Mapped[datetime | None] = mapped_column(DateTime)
    wu_last_scan_status: Mapped[str] = mapped_column(String(32), default="")
    wu_last_success_at: Mapped[datetime | None] = mapped_column(DateTime)
    wu_last_error: Mapped[str] = mapped_column(Text, default="")

    missing_total: Mapped[int] = mapped_column(Integer, default=0)
    missing_required: Mapped[int] = mapped_column(Integer, default=0)  # security + critical updates
    missing_critical: Mapped[int] = mapped_column(Integer, default=0)  # MSRC severity Critical
    software_count: Mapped[int] = mapped_column(Integer, default=0)

    os_kernel_version: Mapped[str] = mapped_column(String(32), default="", server_default="")
    # Exact-build check against Microsoft's Security Update Guide (services/msrc.py).
    msrc_status: Mapped[str] = mapped_column(String(16), default="", server_default="")  # current | behind | unknown | no_data
    msrc_reason: Mapped[str] = mapped_column(String(32), default="", server_default="")
    msrc_open_cves: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    msrc_exploited: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    msrc: Mapped[dict | None] = mapped_column(JSONType)

    criticality: Mapped[int] = mapped_column(Integer, default=2)  # 1 low .. 4 critical
    tags: Mapped[list] = mapped_column(JSONType, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")

    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_inventory_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    agents: Mapped[list[Agent]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    public_key: Mapped[str] = mapped_column(String(64))
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    agent_build: Mapped[str] = mapped_column(String(16), default="")
    enrollment_key_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("enrollment_keys.id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | revoked | uninstalled
    enrolled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_ip: Mapped[str] = mapped_column(String(64), default="")
    uptime_sec: Mapped[int | None] = mapped_column(BigInteger)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_scan_status: Mapped[str] = mapped_column(String(32), default="")
    queued_reports: Mapped[int] = mapped_column(Integer, default=0)
    scan_requested: Mapped[bool] = mapped_column(Boolean, default=False)

    asset: Mapped[Asset] = relationship(back_populates="agents")


class AssetMissingUpdate(Base):
    __tablename__ = "asset_missing_updates"
    __table_args__ = (UniqueConstraint("asset_id", "update_id"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    update_id: Mapped[str] = mapped_column(String(300))
    kb: Mapped[str] = mapped_column(String(16), default="", index=True)
    title: Mapped[str] = mapped_column(Text, default="")
    classification: Mapped[str] = mapped_column(String(64), default="")
    classification_id: Mapped[str] = mapped_column(String(36), default="")
    msrc_severity: Mapped[str] = mapped_column(String(16), default="")
    is_security: Mapped[bool] = mapped_column(Boolean, default=False)
    is_required: Mapped[bool] = mapped_column(Boolean, default=False)
    browse_only: Mapped[bool] = mapped_column(Boolean, default=False)
    is_hidden: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    is_downloaded: Mapped[bool] = mapped_column(Boolean, default=False)
    reboot_required: Mapped[bool] = mapped_column(Boolean, default=False)
    released_at: Mapped[datetime | None] = mapped_column(DateTime)
    cves: Mapped[list] = mapped_column(JSONType, default=list)
    products: Mapped[list] = mapped_column(JSONType, default=list)
    sources: Mapped[list] = mapped_column(JSONType, default=list)
    support_url: Mapped[str] = mapped_column(Text, default="")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AssetInstalledUpdate(Base):
    __tablename__ = "asset_installed_updates"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    kb: Mapped[str] = mapped_column(String(16), default="", index=True)
    title: Mapped[str] = mapped_column(Text, default="")
    installed_at: Mapped[datetime | None] = mapped_column(DateTime)
    source: Mapped[str] = mapped_column(String(16), default="")
    result: Mapped[str] = mapped_column(String(32), default="")
    description: Mapped[str] = mapped_column(String(100), default="")


class AssetSoftware(Base):
    __tablename__ = "asset_software"
    __table_args__ = (Index("ix_asset_software_tenant_name", "tenant_id", "name"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(500))
    version: Mapped[str] = mapped_column(String(100), default="")
    publisher: Mapped[str] = mapped_column(String(500), default="")
    install_date: Mapped[str] = mapped_column(String(32), default="")
    install_location: Mapped[str] = mapped_column(Text, default="")
    scope: Mapped[str] = mapped_column(String(16), default="machine")
    user_sid: Mapped[str] = mapped_column(String(100), default="")
    user_name: Mapped[str] = mapped_column(String(255), default="")
    arch: Mapped[str] = mapped_column(String(16), default="")
    source: Mapped[str] = mapped_column(String(16), default="registry")
    product_code: Mapped[str] = mapped_column(String(40), default="")
    extra: Mapped[dict] = mapped_column(JSONType, default=dict)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset_id", "type", "key"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32))  # missing_update (outdated_software, vulnerability later)
    key: Mapped[str] = mapped_column(String(320))  # kb:KB5034441 | wu:<update guid>
    title: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="unspecified")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | fixed | risk_accepted
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime)
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[dict] = mapped_column(JSONType, default=dict)


class InventoryReport(Base):
    __tablename__ = "inventory_reports"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    agent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("agents.id", ondelete="SET NULL"))
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime)
    schema_version: Mapped[int] = mapped_column(Integer, default=1)
    size_compressed: Mapped[int] = mapped_column(Integer, default=0)
    size_raw: Mapped[int] = mapped_column(Integer, default=0)
    payload: Mapped[bytes] = mapped_column(LargeBinary)  # gzip JSON, kept for re-processing/debugging
    status: Mapped[str] = mapped_column(String(16), default="processed")  # processed | superseded | failed
    error: Mapped[str] = mapped_column(Text, default="")
    processing_ms: Mapped[int] = mapped_column(Integer, default=0)
    scan_duration_ms: Mapped[int] = mapped_column(BigInteger, default=0)
    wu_status: Mapped[str] = mapped_column(String(32), default="")


class MsrcDocument(Base):
    """One Security Update Guide (CVRF) document, e.g. "2026-Nov". Global, not per company."""

    __tablename__ = "msrc_documents"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    initial_release: Mapped[datetime | None] = mapped_column(DateTime)
    current_release: Mapped[datetime | None] = mapped_column(DateTime)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime)
    fix_rows: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="")  # ok | error
    error: Mapped[str] = mapped_column(Text, default="")


class MsrcProduct(Base):
    __tablename__ = "msrc_products"

    product_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(300))
    is_server: Mapped[bool] = mapped_column(Boolean, default=False)
    is_core: Mapped[bool] = mapped_column(Boolean, default=False)
    arch: Mapped[str] = mapped_column(String(8), default="")  # x64 | x86 | arm64 | "" (servers)


class MsrcFix(Base):
    """A CVE fixed for one Windows product by one KB, with the exact build that contains the fix."""

    __tablename__ = "msrc_fixes"
    __table_args__ = (
        UniqueConstraint("cve", "product_id", "kb", "fixed_build"),
        Index("ix_msrc_fixes_product_build", "product_id", "v1", "v2", "v3"),
        Index("ix_msrc_fixes_build", "v1", "v2", "v3"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    cve: Mapped[str] = mapped_column(String(32), index=True)
    product_id: Mapped[str] = mapped_column(String(32))
    kb: Mapped[str] = mapped_column(String(16), index=True)
    supersedes: Mapped[str] = mapped_column(String(16), default="")
    subtype: Mapped[str] = mapped_column(String(40), default="")
    fixed_build: Mapped[str] = mapped_column(String(32))
    v1: Mapped[int] = mapped_column(Integer)
    v2: Mapped[int] = mapped_column(Integer)
    v3: Mapped[int] = mapped_column(Integer)
    v4: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(16), default="")
    cvss: Mapped[float | None] = mapped_column(Float)
    exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    publicly_disclosed: Mapped[bool] = mapped_column(Boolean, default=False)
    title: Mapped[str] = mapped_column(String(500), default="")
    release_date: Mapped[datetime | None] = mapped_column(DateTime)
    document_id: Mapped[str] = mapped_column(String(32), default="")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    # No foreign keys: the audit trail must survive deletion of users, assets and companies.
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    actor: Mapped[str] = mapped_column(String(16))  # user | agent | system
    actor_name: Mapped[str] = mapped_column(String(320), default="")
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[str] = mapped_column(String(32), default="")
    target_id: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[dict] = mapped_column(JSONType, default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
