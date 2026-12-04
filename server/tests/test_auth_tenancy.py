import json
import time

import pyotp
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.agent_builds import MARKER, SLOT_SIZE, stamp_bytes, BuildError

from .conftest import FakeAgent, PASSWORD, inventory, login, make_key, make_tenant, make_user, security_update


def test_login_me_logout(client):
    t = make_tenant("Acme")
    make_user("a@acme.test", "analyst", t)
    assert login(client, "a@acme.test", "wrong password!!").status_code == 401
    r = login(client, "a@acme.test")
    assert r.status_code == 200 and r.json()["role"] == "analyst"
    assert client.get("/api/v1/auth/me").json()["email"] == "a@acme.test"
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/auth/me").status_code == 401


def test_csrf_header_required():
    bare = TestClient(app)
    r = bare.post("/api/v1/auth/login", json={"email": "x@y.z", "password": "x"})
    assert r.status_code == 403


def test_lockout(client, monkeypatch):
    monkeypatch.setattr(settings, "max_login_failures", 3)
    t = make_tenant("Acme")
    make_user("a@acme.test", "analyst", t)
    for _ in range(3):
        login(client, "a@acme.test", "wrong password!!")
    # Correct password is refused while locked, with the same generic message.
    r = login(client, "a@acme.test")
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"


def test_tenant_isolation(client):
    a, b = make_tenant("Acme"), make_tenant("Globex")
    make_user("admin@acme.test", "company_admin", a)
    agent_b = FakeAgent(client)
    agent_b.enroll(make_key(b))
    agent_b.upload(inventory(updates=[security_update()]))

    login(client, "admin@acme.test")
    assert client.get(f"/api/v1/tenants/{b.id}/assets").status_code == 404
    assert client.get(f"/api/v1/tenants/{b.id}/summary").status_code == 404
    # Another company's asset id through your own company path is not found either.
    assert client.get(f"/api/v1/tenants/{a.id}/assets/{agent_b.asset_id}").status_code == 404
    assert client.get(f"/api/v1/tenants/{a.id}/assets").json()["total"] == 0
    assert client.get(f"/api/v1/tenants/{a.id}/updates").json() == []
    assert [x["name"] for x in client.get("/api/v1/tenants").json()] == ["Acme"]


def test_platform_admin_sees_all(client):
    make_tenant("Acme"), make_tenant("Globex")
    make_user("root@vm.test", "platform_admin")
    login(client, "root@vm.test")
    assert {x["name"] for x in client.get("/api/v1/tenants").json()} == {"Acme", "Globex"}
    r = client.post("/api/v1/tenants", json={"name": "Initech"})
    assert r.status_code == 201


def test_role_enforcement(client):
    t = make_tenant("Acme")
    make_user("v@acme.test", "viewer", t)
    make_user("admin@acme.test", "company_admin", t)
    login(client, "v@acme.test")
    assert client.post(f"/api/v1/tenants/{t.id}/enrollment-keys", json={"name": "x"}).status_code == 403
    assert client.post("/api/v1/tenants", json={"name": "Evil"}).status_code == 403
    client.post("/api/v1/auth/logout")

    login(client, "admin@acme.test")
    r = client.post(f"/api/v1/tenants/{t.id}/enrollment-keys", json={"name": "Office PCs", "max_agents": 50})
    assert r.status_code == 201 and r.json()["key"].startswith("vmk_")
    # Company admins cannot mint platform admins.
    r = client.post(f"/api/v1/tenants/{t.id}/users", json={"email": "x@acme.test", "role": "platform_admin", "password": PASSWORD})
    assert r.status_code == 422


def test_mfa_flow(client):
    t = make_tenant("Acme")
    make_user("a@acme.test", "company_admin", t)
    login(client, "a@acme.test")
    secret = client.post("/api/v1/auth/mfa/setup").json()["secret"]
    code = pyotp.TOTP(secret).now()
    assert client.post("/api/v1/auth/mfa/enable", json={"code": code}).status_code == 200
    client.post("/api/v1/auth/logout")

    r = login(client, "a@acme.test")
    assert r.status_code == 401 and r.json()["detail"]["code"] == "mfa_required"
    # The code used to enable MFA cannot be replayed.
    r = login(client, "a@acme.test", totp=code)
    assert r.status_code == 401 and r.json()["detail"]["code"] == "mfa_invalid"
    next_code = pyotp.TOTP(secret).at(int(time.time()) + 30)
    assert login(client, "a@acme.test", totp=next_code).status_code == 200


def test_agent_download_is_stamped(client):
    t = make_tenant("Acme")
    make_user("admin@acme.test", "company_admin", t)
    builds = __import__("pathlib").Path(settings.agent_builds_dir)
    builds.mkdir(parents=True, exist_ok=True)
    fake_exe = b"MZ" + b"\x90" * 1000 + MARKER + b"\x00" * (SLOT_SIZE - len(MARKER)) + b"tail"
    (builds / "vmagent-windows-amd64.exe").write_bytes(fake_exe)

    login(client, "admin@acme.test")
    key = client.post(f"/api/v1/tenants/{t.id}/enrollment-keys", json={"name": "k"}).json()
    r = client.get(f"/api/v1/tenants/{t.id}/enrollment-keys/{key['id']}/download?build=modern")
    assert r.status_code == 200, r.text
    assert 'filename="vmagent-acme.exe"' in r.headers["content-disposition"]
    data = r.content
    assert len(data) == len(fake_exe) and data.endswith(b"tail")
    start = data.index(MARKER) + len(MARKER)
    cfg = json.loads(data[start:start + SLOT_SIZE - len(MARKER)].rstrip(b"\x00"))
    assert cfg == {"server_url": "https://vulnmgr.test", "enrollment_key": key["key"], "tenant_name": "Acme"}
    # A stamped exe cannot be stamped again (no stale key confusion).
    try:
        stamp_bytes(data, {"server_url": "x"})
        raise AssertionError("expected BuildError")
    except BuildError:
        pass
