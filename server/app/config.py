from __future__ import annotations

import base64
import hashlib
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All settings come from VM_* environment variables (or a .env file)."""

    model_config = SettingsConfigDict(env_prefix="VM_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./data/vulnmgr-dev.db"
    data_dir: str = "./data"
    # Used to encrypt stored enrollment keys and TOTP secrets. Required in production.
    # If empty, a random key is generated once and kept in <data_dir>/.secret_key.
    secret_key: str = ""

    # Address agents use to reach this server; stamped into downloaded agents.
    public_url: str = "http://127.0.0.1:8000"
    # PEM of the private CA that issued the server certificate; stamped into downloaded
    # agents so they trust (pin) only that CA. Empty = agents use the Windows trust store.
    agent_ca_pem_file: str = ""
    agent_builds_dir: str = "./agent_builds"
    web_dist_dir: str = "../web/dist"

    cookie_secure: bool = True
    session_hours: int = 12
    dev_mode: bool = False

    # Defaults sent to agents (a company can override them).
    heartbeat_interval_sec: int = 900
    scan_interval_sec: int = 86400
    wu_online_scan: bool = True

    # Microsoft Security Update Guide (CVRF) sync for the exact-build check.
    msrc_sync_enabled: bool = True
    msrc_api_base: str = "https://api.msrc.microsoft.com/cvrf/v3.0"
    msrc_months: int = 24  # how far back to load; hosts further behind are still flagged "behind"
    msrc_sync_hours: int = 6

    stale_agent_days: int = 7
    inventory_retention: int = 10
    max_inventory_compressed: int = 8 * 1024 * 1024
    max_inventory_decompressed: int = 64 * 1024 * 1024
    max_login_failures: int = 10
    lockout_minutes: int = 15


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()


def _secret_bytes() -> bytes:
    if settings.secret_key:
        return settings.secret_key.encode()
    path = Path(settings.data_dir) / ".secret_key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_urlsafe(48))
    return path.read_text().strip().encode()


@lru_cache
def fernet_key() -> bytes:
    return base64.urlsafe_b64encode(hashlib.sha256(b"vulnmgr-fernet-v1:" + _secret_bytes()).digest())


def agent_ca_pem() -> str:
    if settings.agent_ca_pem_file and Path(settings.agent_ca_pem_file).exists():
        return Path(settings.agent_ca_pem_file).read_text()
    return ""
