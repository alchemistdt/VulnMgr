import gzip
import json
import time

from app.config import settings
from app.db import SessionLocal, set_bypass
from app.models import Agent, Asset, EnrollmentKey

from .conftest import FakeAgent, inventory, make_key, make_tenant


def test_enroll_heartbeat_upload(client):
    t = make_tenant("Acme")
    key = make_key(t)
    ag = FakeAgent(client)
    r = ag.enroll(key)
    assert r.status_code == 201, r.text
    assert r.json()["tenant_name"] == "Acme"
    assert r.json()["config"]["heartbeat_interval_sec"] == settings.heartbeat_interval_sec

    r = ag.heartbeat()
    assert r.status_code == 200, r.text
    assert r.json()["scan_now"] is False
    assert "X-VM-Server-Time" in r.headers

    r = ag.upload(inventory())
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "processed"


def test_enrollment_key_rules(client):
    t = make_tenant("Acme")
    assert FakeAgent(client).enroll("vmk_00000000_" + "x" * 32).json()["detail"]["code"] == "invalid_enrollment_key"
    assert FakeAgent(client).enroll("garbage").json()["detail"]["code"] == "invalid_enrollment_key"

    key = make_key(t, max_agents=1)
    assert FakeAgent(client).enroll(key, machine_guid="a", smbios_uuid="a").status_code == 201
    r = FakeAgent(client).enroll(key, machine_guid="b", smbios_uuid="b")
    assert r.status_code == 401 and r.json()["detail"]["code"] == "enrollment_key_exhausted"

    from app.db import utcnow
    key2 = make_key(t, revoked_at=utcnow())
    assert FakeAgent(client).enroll(key2).json()["detail"]["code"] == "enrollment_key_revoked"


def test_signature_attacks(client):
    t = make_tenant("Acme")
    ag = FakeAgent(client)
    ag.enroll(make_key(t))
    body = json.dumps({"agent_version": "0.1.0"}).encode()

    # Body changed after signing.
    r = ag.signed("/agent/v1/heartbeat", body, sign_body=b'{"agent_version":"9"}')
    assert r.status_code == 401 and r.json()["detail"]["code"] == "bad_signature"

    # Signed by a different key.
    imposter = FakeAgent(client)
    r = imposter.signed("/agent/v1/heartbeat", body, agent_id=ag.agent_id)
    assert r.json()["detail"]["code"] == "bad_signature"

    # Stale timestamp; the server tells the agent its clock.
    r = ag.signed("/agent/v1/heartbeat", body, ts=int(time.time()) - 3600)
    assert r.json()["detail"]["code"] == "clock_skew"
    assert abs(int(r.headers["X-VM-Server-Time"]) - time.time()) < 5

    # Replay of an accepted request.
    nonce = "ab" * 16
    assert ag.signed("/agent/v1/heartbeat", body, nonce=nonce).status_code == 200
    r = ag.signed("/agent/v1/heartbeat", body, nonce=nonce)
    assert r.json()["detail"]["code"] == "replay"

    # Unknown agent id.
    r = ag.signed("/agent/v1/heartbeat", body, agent_id="00000000-0000-0000-0000-000000000000")
    assert r.json()["detail"]["code"] == "unknown_agent"


def test_revoked_agent_is_rejected(client):
    t = make_tenant("Acme")
    ag = FakeAgent(client)
    ag.enroll(make_key(t))
    with SessionLocal() as db:
        set_bypass(db)
        db.get(Agent, __import__("uuid").UUID(ag.agent_id)).status = "revoked"
        db.commit()
    assert ag.heartbeat().json()["detail"]["code"] == "agent_revoked"


def test_reinstall_reuses_asset_and_revokes_old_agent(client):
    t = make_tenant("Acme")
    key = make_key(t)
    first, second = FakeAgent(client), FakeAgent(client)
    first.enroll(key)
    second.enroll(key)
    assert first.asset_id == second.asset_id
    assert first.heartbeat().json()["detail"]["code"] == "agent_revoked"
    assert second.heartbeat().status_code == 200
    # A clone (same MachineGuid, different SMBIOS UUID) is a separate asset.
    clone = FakeAgent(client)
    clone.enroll(key, smbios_uuid="UUID-2")
    assert clone.asset_id != first.asset_id
    with SessionLocal() as db:
        set_bypass(db)
        assert db.query(EnrollmentKey).one().use_count == 3


def test_gzip_bomb_and_size_limits(client, monkeypatch):
    t = make_tenant("Acme")
    ag = FakeAgent(client)
    ag.enroll(make_key(t))
    monkeypatch.setattr(settings, "max_inventory_decompressed", 50_000)
    bomb = gzip.compress(b"{" + b" " * 2_000_000 + b"}")
    r = ag.signed("/agent/v1/inventory", bomb, gz=True)
    assert r.status_code == 413 and r.json()["detail"]["code"] == "payload_too_large"

    r = ag.signed("/agent/v1/inventory", gzip.compress(b'{"schema": 1}'), gz=True)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "invalid_payload"


def test_scan_request_reaches_agent(client):
    from .conftest import login, make_user
    t = make_tenant("Acme")
    make_user("admin@acme.test", "company_admin", t)
    ag = FakeAgent(client)
    ag.enroll(make_key(t))
    login(client, "admin@acme.test")
    r = client.post(f"/api/v1/tenants/{t.id}/assets/{ag.asset_id}/scan")
    assert r.status_code == 200, r.text
    assert ag.heartbeat().json()["scan_now"] is True
    assert ag.heartbeat().json()["scan_now"] is False


def test_asset_identity_stored(client):
    t = make_tenant("Acme")
    ag = FakeAgent(client)
    ag.enroll(make_key(t))
    with SessionLocal() as db:
        set_bypass(db)
        a = db.query(Asset).one()
        assert (a.machine_guid, a.smbios_uuid, a.hostname) == ("mg-1", "UUID-1", "PC-01")
