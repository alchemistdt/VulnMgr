import uuid
from datetime import date

from app.db import SessionLocal, set_bypass
from app.models import Asset, AssetMissingUpdate, AssetSoftware, Finding, InventoryReport
from app.services.oslifecycle import evaluate

from .conftest import FakeAgent, definition_update, inventory, make_key, make_tenant, security_update


def _setup(client):
    t = make_tenant("Acme")
    ag = FakeAgent(client)
    assert ag.enroll(make_key(t)).status_code == 201
    return t, ag


def _state(ag):
    with SessionLocal() as db:
        set_bypass(db)
        aid = uuid.UUID(ag.asset_id)
        asset = db.get(Asset, aid)
        findings = {f.key: f for f in db.query(Finding).filter(Finding.asset_id == aid)}
        missing = {m.kb: m for m in db.query(AssetMissingUpdate).filter(AssetMissingUpdate.asset_id == aid)}
        db.expunge_all()
        return asset, findings, missing


def test_required_updates_become_findings(client):
    _, ag = _setup(client)
    r = ag.upload(inventory(updates=[security_update("KB5099999"), definition_update()]))
    assert r.status_code == 202, r.text
    asset, findings, missing = _state(ag)
    assert asset.missing_total == 2
    assert asset.missing_required == 1 and asset.missing_critical == 1
    assert missing["KB5099999"].is_required and not missing["KB2267602"].is_required
    assert set(findings) == {"kb:KB5099999"}
    assert findings["kb:KB5099999"].status == "open" and findings["kb:KB5099999"].severity == "critical"
    assert asset.os_name == "Windows 11 Pro 25H2" and not asset.is_eol


def test_finding_lifecycle_fixed_and_reopened(client):
    _, ag = _setup(client)
    ag.upload(inventory("2026-12-01T10:00:00Z", updates=[security_update("KB5099999")]))
    ag.upload(inventory("2026-12-02T10:00:00Z", updates=[]))
    _, findings, _ = _state(ag)
    f = findings["kb:KB5099999"]
    assert f.status == "fixed" and f.fixed_at is not None

    ag.upload(inventory("2026-12-03T10:00:00Z", updates=[security_update("KB5099999")]))
    _, findings, _ = _state(ag)
    assert findings["kb:KB5099999"].status == "open" and findings["kb:KB5099999"].reopened_count == 1


def test_failed_scan_does_not_close_findings(client):
    _, ag = _setup(client)
    ag.upload(inventory("2026-12-01T10:00:00Z", updates=[security_update("KB5099999")]))
    ag.upload(inventory("2026-12-02T10:00:00Z", scan_status="error"))
    asset, findings, missing = _state(ag)
    assert findings["kb:KB5099999"].status == "open"
    assert "KB5099999" in missing
    assert asset.wu_last_scan_status == "error" and "0x8024402C" in asset.wu_last_error


def test_late_older_report_is_superseded(client):
    _, ag = _setup(client)
    ag.upload(inventory("2026-12-02T10:00:00Z", updates=[]))
    r = ag.upload(inventory("2026-12-01T10:00:00Z", updates=[security_update("KB5099999")]))
    assert r.json()["status"] == "superseded"
    asset, findings, _ = _state(ag)
    assert asset.missing_required == 0 and not findings


def test_localized_classification_uses_guid(client):
    _, ag = _setup(client)
    ag.upload(inventory(updates=[security_update("KB5088888", class_name="Sicherheitsupdates")]))
    asset, _, missing = _state(ag)
    assert missing["KB5088888"].classification == "Security Updates"
    assert asset.missing_required == 1


def test_software_diff_keeps_first_seen(client):
    _, ag = _setup(client)
    sw = [{"name": "7-Zip 23.01 (x64)", "version": "23.01", "publisher": "Igor Pavlov", "scope": "machine", "arch": "x64", "source": "registry"}]
    ag.upload(inventory("2026-12-01T10:00:00Z", software=sw))
    with SessionLocal() as db:
        set_bypass(db)
        first = db.query(AssetSoftware).one().first_seen_at
    ag.upload(inventory("2026-12-02T10:00:00Z", software=sw + [{"name": "Zoom", "version": "6.0", "scope": "user", "source": "registry"}]))
    with SessionLocal() as db:
        set_bypass(db)
        rows = {s.name: s for s in db.query(AssetSoftware)}
        assert rows["7-Zip 23.01 (x64)"].first_seen_at == first and len(rows) == 2
        assert db.query(InventoryReport).count() == 2


def test_eol_windows10_flagged(client):
    _, ag = _setup(client)
    ag.upload(inventory(build=19045, caption="Microsoft Windows 10 Pro", display_version="22H2"))
    asset, _, _ = _state(ag)
    assert asset.is_eol and asset.eol_date == date(2025, 10, 14)
    assert "ESU" in asset.eol_note


def test_lifecycle_table():
    today = date(2026, 12, 4)
    ev = lambda **kw: evaluate(today=today, **{"installation_type": "Client", "edition_id": "Professional",  # noqa: E731
                                                "caption": "", "product_name": "", "display_version": "", **kw})
    assert ev(build=26100, edition_id="Professional").is_eol  # 24H2 Home/Pro ended Oct 2026
    assert not ev(build=26100, edition_id="Enterprise").is_eol
    assert not ev(build=26100, edition_id="EnterpriseS").is_eol  # LTSC 2024
    srv = ev(build=17763, installation_type="Server", caption="Microsoft Windows Server 2019 Standard")
    assert srv.product == "Windows Server 2019" and not srv.is_eol
    assert ev(build=9600, installation_type="Server", caption="Microsoft Windows Server 2012 R2 Standard").is_eol
    w11 = ev(build=22631, product_name="Windows 10 Pro", caption="")
    assert w11.name.startswith("Windows 11")
