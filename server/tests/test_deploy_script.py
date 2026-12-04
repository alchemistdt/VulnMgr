import datetime
import hashlib
import json
import pathlib
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.config import settings
from app.db import SessionLocal, set_bypass
from app.models import EnrollmentKey, Tenant
from app.services.agent_builds import MARKER, SLOT_SIZE
from app.services.deploy import pick_build

from .conftest import FakeAgent, login, make_tenant, make_user


def _fake_build():
    builds = pathlib.Path(settings.agent_builds_dir)
    builds.mkdir(parents=True, exist_ok=True)
    exe = b"MZ" + b"\x90" * 500 + MARKER + b"\x00" * (SLOT_SIZE - len(MARKER)) + b"tail"
    (builds / "vmagent-windows-amd64.exe").write_bytes(exe)
    (builds / "vmagent-setup.exe").write_bytes(exe.replace(b"tail", b"setup"))
    return exe


def _admin(client, name="Acme"):
    t = make_tenant(name)
    make_user(f"admin@{name.lower()}.test", "company_admin", t)
    login(client, f"admin@{name.lower()}.test")
    return t


def _key_from(script: str) -> str:
    return re.search(r"X-VM-Enrollment-Key','([^']+)'", script).group(1)


def test_script_is_short_and_uses_default_key(client):
    t = _admin(client)
    first = client.get(f"/api/v1/tenants/{t.id}/deploy")
    assert first.status_code == 200, first.text
    body = first.json()
    script = body["script"]
    assert "\n" not in script  # a true one-liner
    assert _key_from(script).startswith("vmk_")
    assert ".DownloadFile('https://vulnmgr.test/agent/v1/download'," in script
    assert "Invoke-WebRequest" not in script  # its TLS callback runs where the CA pin cannot (PS 5.1)
    assert not re.search(r"\$(?!env:|_\b|null\b|s\b|c\b|ch\b|e\b)\w+\s*=", script)  # no variables assigned
    assert '& "$env:TEMP\\vmagent-setup.exe" --quiet' in script
    assert "ServerCertificateValidationCallback" not in script  # no private CA configured
    # Same default key on every view; created exactly once.
    assert client.get(f"/api/v1/tenants/{t.id}/deploy").json()["key"]["id"] == body["key"]["id"]
    with SessionLocal() as db:
        set_bypass(db)
        assert db.query(EnrollmentKey).filter(EnrollmentKey.is_default.is_(True)).count() == 1


def test_private_ca_adds_pin_line(client, monkeypatch, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
          .sign(key, hashes.SHA256()))
    pem = tmp_path / "ca.crt"
    pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(settings, "agent_ca_pem_file", str(pem))

    t = _admin(client)
    script = client.get(f"/api/v1/tenants/{t.id}/deploy").json()["script"]
    thumb = ca.fingerprint(hashes.SHA1()).hex().upper()
    assert f"-eq '{thumb}'" in script and "\n" not in script
    assert script.endswith("ServerCertificateValidationCallback=$null")


def test_script_file_download(client):
    t = _admin(client)
    r = client.get(f"/api/v1/tenants/{t.id}/deploy/script.ps1")
    assert r.status_code == 200
    assert r.content.startswith(b"\xef\xbb\xbf") and b"\r\n" in r.content
    assert 'filename="install-vulnmgr-acme.ps1"' in r.headers["content-disposition"]


def test_company_name_cannot_inject_code(client):
    t = _admin(client, "Evil")
    with SessionLocal() as db:
        set_bypass(db)
        db.get(Tenant, t.id).name = "Evil\r\nRemove-Item C:\\ -Recurse -Force #"
        db.commit()
    script = client.get(f"/api/v1/tenants/{t.id}/deploy").json()["script"]
    assert "Evil" not in script  # the one-liner never contains the company name
    ps1 = client.get(f"/api/v1/tenants/{t.id}/deploy/script.ps1").content.decode("utf-8-sig")
    assert len(ps1.strip().splitlines()) == 2  # comment + one-liner, no injected line
    assert not any(line.lstrip().startswith("Remove-Item C:") for line in ps1.splitlines())


def test_roles_and_isolation(client):
    a = _admin(client, "Acme")
    b = make_tenant("Globex")
    assert client.get(f"/api/v1/tenants/{b.id}/deploy").status_code == 404
    client.post("/api/v1/auth/logout")
    make_user("viewer@acme.test", "viewer", a)
    login(client, "viewer@acme.test")
    assert client.get(f"/api/v1/tenants/{a.id}/deploy").status_code == 403


def test_pick_build():
    assert pick_build("", "", "") == "setup"  # default: the universal installer decides on the host
    assert pick_build("", "10.0.19045.0", "AMD64") == "modern"
    assert pick_build("", "10.0.26100.0", "ARM64") == "modern"
    assert pick_build("", "6.1.7601.65536", "AMD64") == "legacy"
    assert pick_build("", "6.3.9600.0", "AMD64") == "legacy"
    assert pick_build("", "10.0.19045.0", "x86") == "legacy-386"
    assert pick_build("", "10.0.19045.0", "x86AMD64") == "modern"  # 32-bit PowerShell on 64-bit Windows
    assert pick_build("legacy", "10.0", "AMD64") == "legacy"


def test_download_endpoint_and_rotation(client):
    exe = _fake_build()
    t = _admin(client)
    key = _key_from(client.get(f"/api/v1/tenants/{t.id}/deploy").json()["script"])
    hdr = {"X-VM-Enrollment-Key": key}

    # What the script requests: the universal installer, stamped for this company.
    r = client.get("/agent/v1/download", headers=hdr)
    assert r.status_code == 200, r.text
    assert r.content.endswith(b"setup") and key.encode() in r.content

    # Direct agent pick by OS still works (Windows 10 x64).
    r = client.get("/agent/v1/download?os=10.0.19045.0&arch=AMD64", headers=hdr)
    assert r.status_code == 200, r.text
    assert r.headers["X-VM-SHA256"] == hashlib.sha256(r.content).hexdigest()
    start = r.content.index(MARKER) + len(MARKER)
    cfg = json.loads(r.content[start:start + SLOT_SIZE - len(MARKER)].rstrip(b"\x00"))
    assert cfg["enrollment_key"] == key and cfg["tenant_name"] == "Acme" and len(r.content) == len(exe)

    # Windows 7 asks for the legacy build (not on this test server).
    r = client.get("/agent/v1/download?os=6.1.7601.65536&arch=AMD64", headers=hdr)
    assert r.status_code == 404 and r.json()["detail"]["code"] == "build_unavailable"
    assert client.get("/agent/v1/download?os=10.0", ).json()["detail"]["code"] == "invalid_enrollment_key"
    assert client.get("/agent/v1/download?build=nope", headers=hdr).status_code == 400

    # An agent installed with the old key keeps working after rotation; the old key stops.
    agent = FakeAgent(client)
    assert agent.enroll(key).status_code == 201
    new_key = _key_from(client.post(f"/api/v1/tenants/{t.id}/deploy/rotate").json()["script"])
    assert new_key != key
    assert client.get("/agent/v1/download", headers=hdr).json()["detail"]["code"] == "enrollment_key_revoked"
    assert client.get("/agent/v1/download", headers={"X-VM-Enrollment-Key": new_key}).status_code == 200
    # The panel's main button: the stamped installer, named for the company.
    key_id = client.get(f"/api/v1/tenants/{t.id}/deploy").json()["key"]["id"]
    r = client.get(f"/api/v1/tenants/{t.id}/enrollment-keys/{key_id}/download")
    assert r.status_code == 200 and 'filename="vmagent-setup-acme.exe"' in r.headers["content-disposition"]
    assert agent.heartbeat().status_code == 200
