import base64
import gzip
import hashlib
import json
import os
import pathlib
import secrets
import tempfile
import time

_TMP = pathlib.Path(tempfile.mkdtemp(prefix="vmtest-"))
os.environ["VM_DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["VM_DATA_DIR"] = str(_TMP)
os.environ["VM_COOKIE_SECURE"] = "false"
os.environ["VM_WEB_DIST_DIR"] = str(_TMP / "no-web")
os.environ["VM_AGENT_BUILDS_DIR"] = str(_TMP / "builds")
os.environ["VM_PUBLIC_URL"] = "https://vulnmgr.test"
os.environ["VM_MSRC_SYNC_ENABLED"] = "false"

import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import SessionLocal, engine, set_bypass  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base, EnrollmentKey, Tenant, User  # noqa: E402
from app.security import encrypt, hash_password, new_enrollment_key, sha256_hex  # noqa: E402
from app.services import ratelimit  # noqa: E402

PASSWORD = "correct horse battery staple"
SECURITY_UPDATES = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
DEFINITION_UPDATES = "e0789628-ce08-4437-be74-2495b842f43b"


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    ratelimit.login_ip_limiter._hits.clear()
    ratelimit.enroll_ip_limiter._hits.clear()
    yield


@pytest.fixture
def client():
    return TestClient(app, headers={"X-VM-CSRF": "1"})


def make_tenant(name: str) -> Tenant:
    with SessionLocal() as db:
        set_bypass(db)
        t = Tenant(name=name)
        db.add(t)
        db.commit()
        return t


def make_user(email: str, role: str, tenant: Tenant | None = None) -> User:
    with SessionLocal() as db:
        set_bypass(db)
        u = User(email=email, role=role, tenant_id=tenant.id if tenant else None, password_hash=hash_password(PASSWORD))
        db.add(u)
        db.commit()
        return u


def make_key(tenant: Tenant, **kw) -> str:
    full, key_id, secret = new_enrollment_key()
    with SessionLocal() as db:
        set_bypass(db)
        db.add(EnrollmentKey(tenant_id=tenant.id, key_id=key_id, secret_hash=sha256_hex(secret),
                             secret_enc=encrypt(full), name="test key", **kw))
        db.commit()
    return full


def login(client: TestClient, email: str, password: str = PASSWORD, totp: str | None = None):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password, "totp_code": totp})


def inventory(collected_at: str = "2026-12-01T10:00:00Z", *, updates=None, scan_status: str = "ok",
              software=None, build: int = 26200, install_type: str = "Client", caption: str = "Microsoft Windows 11 Pro",
              edition: str = "Professional", display_version: str = "25H2", reboot=None, wsus: str = "",
              ubr: int = 1234, kernel: str = "", arch: str = "x64", installed=None) -> dict:
    scans = [{"source": "default", "status": scan_status, "error": "" if scan_status == "ok" else "0x8024402C boom",
              "started_at": collected_at, "duration_ms": 1000, "result_code": 2 if scan_status == "ok" else 4,
              "updates": updates or []}]
    return {
        "schema": 1, "agent_version": "0.1.0", "agent_build": "modern", "collected_at": collected_at,
        "duration_ms": 5000,
        "host": {"hostname": "PC-01", "domain": "corp.test", "fqdn": "pc-01.corp.test", "machine_guid": "mg-1",
                 "smbios_uuid": "UUID-1", "interfaces": [{"name": "Ethernet", "mac": "00:11:22:33:44:55", "ips": ["10.0.0.5"]}]},
        "os": {"product_name": "Windows 10 Pro", "caption": caption, "edition_id": edition,
               "display_version": display_version, "current_build": str(build), "build_number": build, "ubr": ubr,
               "installation_type": install_type, "arch": arch, "kernel_version": kernel},
        "reboot": {"pending": bool(reboot), "reasons": reboot or []},
        "windows_update": {"service_start_type": "manual", "wsus_server": wsus, "use_wu_server": bool(wsus), "scans": scans},
        "installed_updates": installed if installed is not None else [
            {"kb": "KB5000001", "title": "2026-11 Cumulative Update (KB5000001)",
             "installed_at": "2026-11-12T03:00:00Z", "source": "wu_history", "result": "succeeded"}],
        "software": software if software is not None else [
            {"name": "Mozilla Firefox (x64 en-US)", "version": "150.0", "publisher": "Mozilla", "scope": "machine",
             "arch": "x64", "source": "registry"}],
        "errors": [],
    }


def security_update(kb: str = "KB5099999", severity: str = "Critical", class_name: str = "Security Updates",
                    update_id: str | None = None) -> dict:
    return {"update_id": update_id or f"uid-{kb.lower()}", "title": f"2026-12 Cumulative Update ({kb})", "kbs": [kb],
            "cves": ["CVE-2026-0001"], "msrc_severity": severity, "type": 1, "browse_only": False,
            "categories": [{"id": SECURITY_UPDATES, "name": class_name, "type": "UpdateClassification"},
                           {"id": "p1", "name": "Windows 11", "type": "Product"}],
            "released_at": "2026-12-09T00:00:00Z"}


def definition_update() -> dict:
    return {"update_id": "uid-defs", "title": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602",
            "kbs": ["KB2267602"], "msrc_severity": "", "type": 1,
            "categories": [{"id": DEFINITION_UPDATES, "name": "Definition Updates", "type": "UpdateClassification"}]}


class FakeAgent:
    """Speaks the agent protocol exactly as the Go agent does."""

    def __init__(self, client: TestClient):
        self.client = client
        self.priv = Ed25519PrivateKey.generate()
        self.agent_id: str | None = None
        self.asset_id: str | None = None

    def pub_b64(self) -> str:
        return base64.b64encode(self.priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def enroll(self, key: str, machine_guid: str = "mg-1", smbios_uuid: str = "UUID-1"):
        r = self.client.post("/agent/v1/enroll", json={
            "enrollment_key": key, "public_key": self.pub_b64(), "agent_version": "0.1.0", "agent_build": "modern",
            "host": {"hostname": "PC-01", "domain": "corp.test", "machine_guid": machine_guid,
                     "smbios_uuid": smbios_uuid, "os_caption": "Microsoft Windows 11 Pro", "os_build": "26200"}})
        if r.status_code == 201:
            self.agent_id, self.asset_id = r.json()["agent_id"], r.json()["asset_id"]
        return r

    def signed(self, path: str, body: bytes, *, gz: bool = False, ts: int | None = None, nonce: str | None = None,
               sign_body: bytes | None = None, agent_id: str | None = None):
        ts_s = str(ts if ts is not None else int(time.time()))
        nonce = nonce or secrets.token_hex(16)
        digest = hashlib.sha256(sign_body if sign_body is not None else body).hexdigest()
        canonical = "\n".join(["VMSIG1", "POST", path, ts_s, nonce, digest]).encode()
        headers = {"X-VM-Agent": agent_id or self.agent_id, "X-VM-Timestamp": ts_s, "X-VM-Nonce": nonce,
                   "X-VM-Signature": base64.b64encode(self.priv.sign(canonical)).decode(),
                   "Content-Type": "application/json"}
        if gz:
            headers["Content-Encoding"] = "gzip"
        return self.client.post(path, content=body, headers=headers)

    def heartbeat(self, **kw):
        return self.signed("/agent/v1/heartbeat", json.dumps({"agent_version": "0.1.0"}).encode(), **kw)

    def upload(self, inv: dict, **kw):
        return self.signed("/agent/v1/inventory", gzip.compress(json.dumps(inv).encode()), gz=True, **kw)
