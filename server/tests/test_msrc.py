"""Exact-build check against Microsoft's Security Update Guide data (synthetic CVRF documents
shaped like the real API: products, Threats types 1/3, CVSS sets, Type-2 remediations with FixedBuild)."""
import uuid
from datetime import datetime

from app.db import SessionLocal, set_bypass
from app.models import Asset, Finding, MsrcDocument
from app.services import msrc

from .conftest import FakeAgent, inventory, login, make_key, make_tenant, make_user, security_update

PRODUCTS = {
    "20438": "Windows 11 Version 25H2 for x64-based Systems",
    "20437": "Windows 11 Version 25H2 for ARM64-based Systems",
    "12097": "Windows 10 Version 22H2 for x64-based Systems",
    "12390": "Windows 11 Version 24H2 for x64-based Systems",
    "12436": "Windows Server 2025",
    "12437": "Windows Server 2025 (Server Core installation)",
    "10483": "Windows Server 2012 R2",
    "99999": "Microsoft Office LTSC 2024",  # not an OS product: ignored
}


def fix(kb, build, products, subtype="Security Update", supersedes=""):
    return {"Description": {"Value": kb}, "Supercedence": supersedes, "ProductID": products, "Type": 2,
            "SubType": subtype, "FixedBuild": build}


def vuln(cve, released, fixes, severity="Important", exploited=False, cvss=7.8):
    pids = sorted({p for f in fixes for p in f["ProductID"]})
    return {
        "CVE": cve, "Title": {"Value": f"Test vulnerability {cve}"}, "ReleaseDate": released, "ReleaseDateSpecified": True,
        "Threats": [{"Type": 3, "Description": {"Value": severity}, "ProductID": pids},
                    {"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{'Yes' if exploited else 'No'}"}}],
        "CVSSScoreSets": [{"BaseScore": cvss, "ProductID": pids}],
        "Remediations": fixes + [{"Type": 3, "SubType": "Release Notes", "ProductID": pids}],
    }


W11, W10, W11_24, S25, S25C, S12 = ["20438"], ["12097"], ["12390"], ["12436"], ["12437"], ["10483"]

DOC = {
    "ProductTree": {"FullProductName": [{"ProductID": k, "Value": v} for k, v in PRODUCTS.items()]},
    "Vulnerability": [
        # October: Win11 25H2 -> 26200.9711 (KB5127648)
        vuln("CVE-2026-1001", "2026-10-13T07:00:00Z", [fix("5127648", "10.0.26200.9711", W11)], "Important"),
        # November: 26200.9974 (KB5132061), plus a hotpatch build 26200.9911 (KB5132043)
        vuln("CVE-2026-2001", "2026-11-10T08:00:00Z",
             [fix("5132061", "10.0.26200.9974", W11, supersedes="5127648"),
              fix("5132043", "10.0.26200.9911", W11, subtype="Security Hotpatch Update")], "Critical", exploited=True, cvss=9.8),
        vuln("CVE-2026-2002", "2026-11-10T08:00:00Z", [fix("5132061", "10.0.26200.9974", W11)], "Important"),
        # Servicing stack updates never count (they do not change the OS build).
        vuln("CVE-2026-2003", "2026-11-10T08:00:00Z", [fix("5131083", "10.0.26200.9999", W11, subtype="Servicing Stack Update")]),
        # Windows 10 22H2 (ESU) and Server 2025 / Win11 24H2 sharing build 26100, and 2012 R2 (kernel version).
        vuln("CVE-2026-3001", "2026-11-10T08:00:00Z", [fix("5131096", "10.0.19045.7846", W10)], "Critical"),
        vuln("CVE-2026-4001", "2026-11-10T08:00:00Z", [fix("5131080", "10.0.26100.33822", S25 + S25C)], "Important"),
        vuln("CVE-2026-4002", "2026-11-10T08:00:00Z", [fix("5132061", "10.0.26100.9974", W11_24)], "Moderate"),
        vuln("CVE-2026-5001", "2026-11-10T08:00:00Z", [fix("5126836", "6.3.9600.23470", S12, subtype="Monthly Rollup")]),
        # Not an OS product.
        vuln("CVE-2026-6001", "2026-11-10T08:00:00Z", [fix("5002700", "16.0.10417.20000", ["99999"])]),
    ],
}


def load_doc():
    products, rows = msrc.parse_document(DOC, "2026-Nov", datetime(2026, 11, 10))
    with SessionLocal() as db:
        set_bypass(db)
        msrc.store_document(db, products, rows)
        db.merge(MsrcDocument(id="2026-Nov", status="ok", initial_release=datetime(2026, 11, 10)))
        db.commit()
    return products, rows


def setup_host(client, **inv_kwargs):
    t = make_tenant("Acme")
    make_user("admin@acme.test", "company_admin", t)
    ag = FakeAgent(client)
    assert ag.enroll(make_key(t)).status_code == 201
    r = ag.upload(inventory(**inv_kwargs))
    assert r.status_code == 202 and r.json()["status"] == "processed", r.text
    with SessionLocal() as db:
        set_bypass(db)
        a = db.get(Asset, uuid.UUID(ag.asset_id))
        f = db.query(Finding).filter(Finding.asset_id == a.id, Finding.type == "os_build").one_or_none()
        db.expunge_all()
    return t, ag, a, f


def test_parse_keeps_only_os_build_fixes():
    products, rows = msrc.parse_document(DOC, "2026-Nov", datetime(2026, 11, 10))
    assert "99999" not in products and len(products) == 7
    subtypes = {r["subtype"] for r in rows}
    assert "Servicing Stack Update" not in subtypes and "Security Hotpatch Update" in subtypes
    r = next(r for r in rows if r["cve"] == "CVE-2026-2001" and r["kb"] == "KB5132061")
    assert (r["v3"], r["v4"], r["severity"], r["exploited"], r["cvss"]) == (26200, 9974, "critical", True, 9.8)
    assert r["supersedes"] == "KB5127648"


def test_no_data_before_first_sync(client):
    _, _, a, f = setup_host(client)
    assert a.msrc_status == "no_data" and f is None


def test_behind_with_exact_kb_cves_and_reason(client):
    load_doc()
    # On the October build: November's KB is missing; Windows Update reports nothing missing.
    _, ag, a, f = setup_host(client, build=26200, ubr=9711, updates=[])
    assert a.msrc_status == "behind" and a.msrc["latest_kb"] == "KB5132061"
    assert a.msrc["updates_behind"] == 1 and a.msrc_open_cves == 2 and a.msrc_exploited == 1
    assert a.msrc["max_severity"] == "critical" and a.msrc["products"] == [PRODUCTS["20438"]]
    assert a.msrc_reason == "not_offered"
    assert f is not None and f.status == "open" and f.severity == "critical"

    r = client.get(f"/api/v1/tenants/{a.tenant_id}/assets/{a.id}/cves")
    assert r.status_code == 401  # not signed in
    login(client, "admin@acme.test")
    body = client.get(f"/api/v1/tenants/{a.tenant_id}/assets/{a.id}/cves").json()
    assert [c["cve"] for c in body["items"]] == ["CVE-2026-2001", "CVE-2026-2002"]  # exploited first
    assert body["items"][0]["exploited"] and body["items"][0]["kb"] == "KB5132061"

    # Once Windows Update also lists the KB, the os_build finding closes (the missing_update one covers it).
    ag.upload(inventory("2026-12-02T10:00:00Z", build=26200, ubr=9711, updates=[security_update("KB5132061")]))
    with SessionLocal() as db:
        set_bypass(db)
        a2 = db.get(Asset, a.id)
        f2 = db.query(Finding).filter(Finding.asset_id == a.id, Finding.type == "os_build").one()
        assert a2.msrc_reason == "consistent" and f2.status == "fixed"


def test_current_build(client):
    load_doc()
    _, _, a, f = setup_host(client, build=26200, ubr=9974, updates=[])
    assert a.msrc_status == "current" and a.msrc_open_cves == 0 and f is None
    assert a.msrc["level_kb"] == "KB5132061"


def test_hotpatch_build_counts_as_that_month(client):
    load_doc()
    _, _, a, _ = setup_host(client, build=26200, ubr=9911, updates=[])
    assert a.msrc_status == "current" and a.msrc["hotpatch"] is True


def test_eol_windows10_is_esu_only(client):
    load_doc()
    _, _, a, f = setup_host(client, build=19045, ubr=6466, caption="Microsoft Windows 10 Pro", display_version="22H2",
                            updates=[])
    assert a.is_eol and a.msrc_status == "behind" and a.msrc_reason == "esu_only"
    assert a.msrc["latest_kb"] == "KB5131096" and f.status == "open"


def test_server_and_client_sharing_a_build_are_told_apart(client):
    load_doc()
    _, _, srv, _ = setup_host(client, build=26100, ubr=33650, install_type="Server",
                              caption="Microsoft Windows Server 2025 Standard", display_version="24H2", updates=[])
    assert srv.msrc["products"] == ["Windows Server 2025"] and srv.msrc["latest_kb"] == "KB5131080"


def test_arm64_host_is_matched_to_arm64_product_only(client):
    load_doc()
    _, _, a, _ = setup_host(client, build=26200, ubr=9711, arch="arm64", updates=[])
    # This synthetic document only has fixes for the x64 product.
    assert a.msrc_status == "unknown" and "no fixes" in a.msrc["note"]


def test_legacy_host_uses_kernel_version(client):
    load_doc()
    _, _, a, _ = setup_host(client, build=9600, ubr=0, kernel="6.3.9600.23000", install_type="Server",
                            caption="Microsoft Windows Server 2012 R2 Standard", display_version="", updates=[])
    assert a.msrc["host_version"] == "6.3.9600.23000" and a.msrc_status == "behind"
    assert a.msrc["latest_kb"] == "KB5126836"


def test_installed_but_not_rebooted(client):
    load_doc()
    installed = [{"kb": "KB5132061", "title": "2026-11 Cumulative Update (KB5132061)", "installed_at": "2026-11-12T03:00:00Z",
                  "source": "wu_history", "result": "succeeded"}]
    _, _, a, _ = setup_host(client, build=26200, ubr=9711, updates=[], installed=installed, reboot=["cbs"])
    assert a.msrc_status == "behind" and a.msrc_reason == "reboot_pending"


def test_failed_windows_update_check_is_the_reason(client):
    load_doc()
    _, _, a, _ = setup_host(client, build=26200, ubr=9711, scan_status="error")
    assert a.msrc_reason == "wu_failing"


def test_sync_loads_new_and_revised_documents_only(client, monkeypatch):
    calls = []
    listing = {"value": [
        {"ID": "2026-Nov", "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-12-01T00:00:00Z",
         "CvrfUrl": "https://msrc.test/2026-Nov", "DocumentTitle": "November 2026 Security Updates"},
        {"ID": "2015-Jan", "InitialReleaseDate": "2015-01-13T08:00:00Z", "CurrentReleaseDate": "2015-01-13T08:00:00Z",
         "CvrfUrl": "https://msrc.test/2015-Jan"},
    ]}

    def fake_get(url):
        calls.append(url)
        return listing if url.endswith("/updates") else DOC

    monkeypatch.setattr(msrc.settings, "msrc_months", 24)
    s1 = msrc.sync(fetch=fake_get)
    assert s1["documents_loaded"] == 1 and "https://msrc.test/2015-Jan" not in calls  # outside the window
    calls.clear()
    assert msrc.sync(fetch=fake_get)["documents_loaded"] == 0  # unchanged: not downloaded again
    assert calls == [f"{msrc.settings.msrc_api_base}/updates"]
    listing["value"][0]["CurrentReleaseDate"] = "2026-12-04T00:00:00Z"  # Microsoft revised it
    assert msrc.sync(fetch=fake_get)["documents_loaded"] == 1
    with SessionLocal() as db:
        assert msrc.status(db)["documents"] == 1
