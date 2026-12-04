"""Script-based deployment: each company gets one default enrollment key, created
automatically, and a short PowerShell install script that carries it.

The script is deliberately small: download the stamped agent, run `install`. Work that
does not need to be in it lives elsewhere:
  - build choice (modern / legacy / 32-bit): the server picks it from the OS version and
    architecture the script sends (see pick_build);
  - download integrity: TLS (plus the pin line below for a private CA);
  - idempotence: `vmagent install` upgrades in place and keeps an existing identity.

It runs on Windows PowerShell 2.0+ (Windows 7 SP1 / Server 2008 R2 and newer).
"""
from __future__ import annotations

import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import agent_ca_pem, settings
from ..db import utcnow
from ..models import EnrollmentKey, Tenant, User
from ..security import encrypt, decrypt, new_enrollment_key, sha256_hex

DEFAULT_KEY_NAME = "Install script key"


def agent_embed_config(tenant: Tenant, full_key: str) -> dict:
    """Config stamped into a downloaded agent exe."""
    cfg = {"server_url": settings.public_url, "enrollment_key": full_key, "tenant_name": tenant.name}
    ca = agent_ca_pem()
    if ca:
        cfg["ca_pem"] = ca
    return cfg


def pick_build(build: str, os_version: str, arch: str) -> str:
    """Choose what to download. Default: the universal installer, which decides on the host.
    With os/arch (`arch` = PROCESSOR_ARCHITECTURE + PROCESSOR_ARCHITEW6432, so a 32-bit
    PowerShell on 64-bit Windows still reports AMD64) the server picks the agent directly."""
    if build:
        return build
    if not os_version and not arch:
        return "setup"
    a = arch.lower()
    if "x86" in a and "amd64" not in a and "arm64" not in a:
        return "legacy-386"
    try:
        major = int(os_version.strip().split(".")[0])
    except ValueError:
        major = 10
    return "modern" if major >= 10 else "legacy"


# --- default key -------------------------------------------------------------------------

def _usable(k: EnrollmentKey, now) -> bool:
    return (k.revoked_at is None and (k.expires_at is None or k.expires_at > now)
            and (k.max_agents is None or k.use_count < k.max_agents))


def create_default_key(db: Session, tenant: Tenant, user: User | None, ip: str = "") -> tuple[EnrollmentKey, str]:
    full, key_id, secret = new_enrollment_key()
    k = EnrollmentKey(tenant_id=tenant.id, key_id=key_id, secret_hash=sha256_hex(secret), secret_enc=encrypt(full),
                      name=DEFAULT_KEY_NAME, created_by=user.id if user else None, is_default=True)
    db.add(k)
    db.flush()
    audit(db, "enrollment_key.created", tenant_id=tenant.id, user=user, actor="user" if user else "system",
          target_type="enrollment_key", target_id=k.id, ip=ip,
          details={"name": k.name, "key_id": key_id, "default": True})
    return k, full


def ensure_default_key(db: Session, tenant: Tenant, user: User | None, ip: str = "") -> tuple[EnrollmentKey, str]:
    """Return the company's usable default key, creating one if there is none."""
    now = utcnow()
    for k in db.scalars(
        select(EnrollmentKey)
        .where(EnrollmentKey.tenant_id == tenant.id, EnrollmentKey.is_default.is_(True), EnrollmentKey.revoked_at.is_(None))
        .order_by(EnrollmentKey.created_at.desc())
    ):
        full = decrypt(k.secret_enc)
        if full and _usable(k, now):
            return k, full
    return create_default_key(db, tenant, user, ip)


def rotate_default_key(db: Session, tenant: Tenant, user: User | None, ip: str = "") -> tuple[EnrollmentKey, str]:
    """Revoke the current default key (installed agents keep working) and issue a new one."""
    now = utcnow()
    for k in db.scalars(select(EnrollmentKey).where(
        EnrollmentKey.tenant_id == tenant.id, EnrollmentKey.is_default.is_(True), EnrollmentKey.revoked_at.is_(None)
    )):
        k.revoked_at = now
        audit(db, "enrollment_key.revoked", tenant_id=tenant.id, user=user, target_type="enrollment_key",
              target_id=k.id, ip=ip, details={"name": k.name, "reason": "rotated"})
    return create_default_key(db, tenant, user, ip)


# --- the script ----------------------------------------------------------------------------

def script_filename(tenant: Tenant) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", tenant.name.lower()).strip("-")[:40] or "company"
    return f"install-vulnmgr-{slug}.ps1"


def ca_thumbprint() -> str:
    """SHA-1 thumbprint of the private CA, in the format .NET's X509Certificate2.Thumbprint uses."""
    pem = agent_ca_pem().strip()
    if not pem:
        return ""
    cert = x509.load_pem_x509_certificate(pem.encode())
    return cert.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303 - certificate identity, not a signature


def render_script(tenant: Tenant, full_key: str) -> str:
    url = settings.public_url.rstrip("/")
    # The URL sits in a double-quoted PowerShell string; refuse anything that could expand there.
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._~\-/]*)?", url):
        raise ValueError("VM_PUBLIC_URL contains characters that cannot go into the install script")
    if not re.fullmatch(r"vmk_[0-9a-f]{8}_[A-Za-z0-9_-]+", full_key):
        raise ValueError("unexpected enrollment key format")
    # One line, no variables, for an elevated Windows PowerShell. It downloads the universal installer
    # (which detects the Windows version itself) and runs it.
    # WebClient, not Invoke-WebRequest: Windows PowerShell 5.1 validates certificates for
    # Invoke-WebRequest on a worker thread where the pinning script block cannot run.
    parts = ["[Net.ServicePointManager]::SecurityProtocol=3072"]
    thumb = ca_thumbprint()
    if thumb:
        # Trust only certificates issued by the VulnMgr CA (works even where Windows does not trust it).
        parts.append(
            "[Net.ServicePointManager]::ServerCertificateValidationCallback={param($s,$c,$ch,$e) -not($e -band 3) "
            f"-and $ch.ChainElements[$ch.ChainElements.Count-1].Certificate.Thumbprint -eq '{thumb}' "
            "-and -not($ch.ChainStatus|Where-Object{$_.Status -ne 'UntrustedRoot'})}"
        )
    parts += [
        f"(New-Object Net.WebClient | ForEach-Object {{ $_.Headers.Add('X-VM-Enrollment-Key','{full_key}'); $_ }})"
        f".DownloadFile('{url}/agent/v1/download', \"$env:TEMP\\vmagent-setup.exe\")",
        '& "$env:TEMP\\vmagent-setup.exe" --quiet',
        'Remove-Item "$env:TEMP\\vmagent-setup.exe"',
    ]
    if thumb:
        parts.append("[Net.ServicePointManager]::ServerCertificateValidationCallback=$null")
    return "; ".join(parts)


def render_script_file(tenant: Tenant, full_key: str) -> str:
    """The one-liner as a .ps1 (for GPO / Intune / RMM), with a comment line naming the company."""
    company = re.sub(r"[\x00-\x1f\x7f]", " ", tenant.name)[:80]  # comment only; never a newline
    return f"# VulnMgr agent for {company} - run as Administrator or SYSTEM\n{render_script(tenant, full_key)}\n"
