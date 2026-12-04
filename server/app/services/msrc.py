"""Exact-build check against Microsoft's Security Update Guide (MSRC CVRF API).

Windows Update on a host answers "what does this host's update source offer?". This module answers
an independent question from Microsoft's published data: "for this host's exact product and build,
which security fixes exist that the build does not contain yet?".

How a host is matched (data-driven, so new Windows versions work without code changes):
  - Every fix in the CVRF data carries the exact build that contains it, e.g. 10.0.19045.7846.
  - A host's version is 10.0.<build>.<UBR> on Windows 10/11 and Server 2016+. On older systems
    (no UBR) Microsoft lists the kernel file version, so the agent reports ntoskrnl.exe's version.
  - Products are the ones with fixes on the host's major.minor.build, then narrowed by server vs client,
    Server Core, and CPU architecture (they share builds: Server 2016 / Windows 10 1607, ...).
  - "Security Hotpatch Update" fixes only count for a host that is exactly on a hotpatch build.
    Servicing stack updates are ignored: they do not change the OS build.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import SessionLocal, engine, set_bypass, set_tenant, utcnow
from ..models import (
    Asset,
    AssetInstalledUpdate,
    AssetMissingUpdate,
    Finding,
    MsrcDocument,
    MsrcFix,
    MsrcProduct,
)

log = logging.getLogger("vulnmgr.msrc")

OS_PRODUCT_RE = re.compile(r"^Windows (1\d|7|8|RT|Server)\b", re.I)
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$")
HOTPATCH = "security hotpatch update"
BUILD_SUBTYPES = {"security update", "monthly rollup", "security only", HOTPATCH}
SEVERITY_RANK = {"critical": 4, "important": 3, "moderate": 2, "low": 1, "": 0}

REASONS = {
    "consistent": "Windows Update on the host also reports this update as missing.",
    "reboot_pending": "The update is installed but the host has not restarted, so the old build is still running.",
    "esu_only": "This Windows version is out of support. Microsoft still ships these fixes through Extended Security "
                "Updates (ESU); this host does not receive them (no ESU license or not activated).",
    "wsus_not_approved": "The host gets updates from WSUS, which does not offer this update (not approved or not synced). "
                         "A direct Microsoft Update check was not possible.",
    "deferred": "A Windows Update for Business policy defers quality updates on this host; the update is still inside "
                "the deferral period.",
    "wu_failing": "The host's Windows Update check is failing, so the host cannot tell what is missing.",
    "not_offered": "Windows Update on this host does not offer the update. Check the Windows Update service, update "
                   "policies (for example a target release or pause), or whether the update was hidden.",
}


# --- parsing ---------------------------------------------------------------------------

def _version(s: str) -> tuple[int, int, int, int] | None:
    m = VERSION_RE.match((s or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]


def product_attrs(name: str) -> dict:
    n = name.lower()
    arch = "arm64" if "arm64" in n else "x86" if "32-bit" in n else "x64" if "x64" in n else ""
    return {"is_server": "server" in n, "is_core": "server core" in n, "arch": arch}


def _cvrf_date(value: str | None) -> datetime | None:
    if not value or value.startswith("0001"):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None)
    except ValueError:
        return None


def parse_document(doc: dict, doc_id: str, doc_date: datetime | None) -> tuple[dict[str, str], list[dict]]:
    """Windows OS products and their fixes (one row per CVE x product x KB x fixed build)."""
    products = {
        p["ProductID"]: p["Value"]
        for p in (doc.get("ProductTree") or {}).get("FullProductName", [])
        if OS_PRODUCT_RE.match(p.get("Value", ""))
    }
    rows: dict[tuple, dict] = {}
    for v in doc.get("Vulnerability", []):
        cve = (v.get("CVE") or "").strip()
        if not cve:
            continue
        title = ((v.get("Title") or {}).get("Value") or "")[:500]
        # The CVE's publication date. A KB's release date is derived from these in _kb_release().
        released = _cvrf_date(v.get("ReleaseDate")) or doc_date
        severity: dict[str, str] = {}
        exploited = disclosed = False
        for t in v.get("Threats", []):
            val = ((t.get("Description") or {}).get("Value") or "").strip()
            if t.get("Type") == 3:
                for p in t.get("ProductID", []):
                    severity[p] = val.lower()
            elif t.get("Type") == 1:
                exploited = exploited or "exploited:yes" in val.lower()
                disclosed = disclosed or "publicly disclosed:yes" in val.lower()
        cvss: dict[str, float] = {}
        for s in v.get("CVSSScoreSets", []):
            for p in s.get("ProductID", []):
                if isinstance(s.get("BaseScore"), (int, float)):
                    cvss[p] = float(s["BaseScore"])
        for r in v.get("Remediations", []):
            subtype = (r.get("SubType") or "").strip()
            if r.get("Type") != 2 or subtype.lower() not in BUILD_SUBTYPES:
                continue
            fixed = (r.get("FixedBuild") or "").strip()
            ver = _version(fixed)
            kb_num = ((r.get("Description") or {}).get("Value") or "").strip()
            if not ver or not kb_num.isdigit():
                continue
            for p in r.get("ProductID", []):
                if p not in products:
                    continue
                key = (cve, p, f"KB{kb_num}", fixed)
                rows[key] = {
                    "cve": cve, "product_id": p, "kb": f"KB{kb_num}",
                    "supersedes": f"KB{r['Supercedence']}" if str(r.get("Supercedence") or "").isdigit() else "",
                    "subtype": subtype[:40], "fixed_build": fixed,
                    "v1": ver[0], "v2": ver[1], "v3": ver[2], "v4": ver[3],
                    "severity": severity.get(p, "") if severity.get(p, "") in SEVERITY_RANK else "",
                    "cvss": cvss.get(p), "exploited": exploited, "publicly_disclosed": disclosed,
                    "title": title, "release_date": released, "document_id": doc_id,
                }
    return products, list(rows.values())


# --- sync -------------------------------------------------------------------------------------

_sync_lock = threading.Lock()
_state: dict = {"running": False, "last_error": "", "last_finished_at": None, "last_summary": None}


def _insert(table):
    if engine.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    return insert(table)


def store_document(db: Session, products: dict[str, str], rows: list[dict]) -> None:
    for pid, name in products.items():
        stmt = _insert(MsrcProduct).values(product_id=pid, name=name, **product_attrs(name))
        db.execute(stmt.on_conflict_do_update(index_elements=["product_id"], set_={"name": name, **product_attrs(name)}))
    for i in range(0, len(rows), 500):
        stmt = _insert(MsrcFix).values(rows[i:i + 500])
        db.execute(stmt.on_conflict_do_update(
            index_elements=["cve", "product_id", "kb", "fixed_build"],
            # Revisions can change severity, CVSS and exploitation status.
            set_={c: stmt.excluded[c] for c in ("severity", "cvss", "exploited", "publicly_disclosed", "title",
                                                "release_date")},
        ))


def sync(months: int | None = None, fetch=None, force: bool = False) -> dict:
    """Download new or revised CVRF documents and re-check every asset. Safe to call concurrently.
    force=True reloads every document in the window (after a parser change)."""
    if not _sync_lock.acquire(blocking=False):
        return {"skipped": "a sync is already running"}
    _state["running"] = True
    started = time.monotonic()
    summary = {"documents_checked": 0, "documents_loaded": 0, "fix_rows": 0, "errors": []}
    try:
        months = months or settings.msrc_months
        since = utcnow() - timedelta(days=31 * months)
        client = httpx.Client(timeout=300, follow_redirects=True,
                              headers={"Accept": "application/json", "User-Agent": "VulnMgr-server"})
        get = fetch or (lambda url: client.get(url).raise_for_status().json())
        try:
            docs = get(f"{settings.msrc_api_base}/updates")["value"]
            with SessionLocal() as db:
                set_bypass(db)
                known = {d.id: d for d in db.scalars(select(MsrcDocument))}
            todo = []
            for d in docs:
                initial = _cvrf_date(d.get("InitialReleaseDate"))
                current = _cvrf_date(d.get("CurrentReleaseDate"))
                if not initial or initial < since:
                    continue
                summary["documents_checked"] += 1
                k = known.get(d["ID"])
                if force or k is None or k.status != "ok" or k.current_release != current:
                    todo.append((initial, current, d))
            for initial, current, d in sorted(todo, key=lambda x: x[0]):
                try:
                    products, rows = parse_document(get(d["CvrfUrl"]), d["ID"], initial)
                    with SessionLocal() as db:
                        set_bypass(db)
                        store_document(db, products, rows)
                        db.merge(MsrcDocument(id=d["ID"], title=(d.get("DocumentTitle") or "")[:300],
                                              initial_release=initial, current_release=current, fetched_at=utcnow(),
                                              fix_rows=len(rows), status="ok", error=""))
                        db.commit()
                    summary["documents_loaded"] += 1
                    summary["fix_rows"] += len(rows)
                    log.info("MSRC %s: %d Windows fix rows", d["ID"], len(rows))
                except Exception as e:  # one bad document must not stop the others
                    log.exception("MSRC document %s failed", d.get("ID"))
                    summary["errors"].append(f"{d.get('ID')}: {type(e).__name__}: {e}"[:300])
                    with SessionLocal() as db:
                        set_bypass(db)
                        db.merge(MsrcDocument(id=d["ID"], title=(d.get("DocumentTitle") or "")[:300],
                                              initial_release=initial, current_release=None, fetched_at=utcnow(),
                                              status="error", error=str(e)[:2000]))
                        db.commit()
        finally:
            client.close()
        if summary["documents_loaded"]:
            summary["assets_rechecked"] = reevaluate_all()
        _state["last_error"] = "; ".join(summary["errors"])
    except Exception as e:
        log.exception("MSRC sync failed")
        _state["last_error"] = f"{type(e).__name__}: {e}"[:500]
        summary["errors"].append(_state["last_error"])
    finally:
        summary["seconds"] = round(time.monotonic() - started, 1)
        _state.update(running=False, last_finished_at=utcnow(), last_summary=summary)
        _sync_lock.release()
    return summary


def status(db: Session) -> dict:
    set_bypass(db)
    docs = db.scalar(select(func.count()).select_from(MsrcDocument).where(MsrcDocument.status == "ok")) or 0
    latest = db.scalar(select(func.max(MsrcDocument.initial_release)).where(MsrcDocument.status == "ok"))
    fetched = db.scalar(select(func.max(MsrcDocument.fetched_at)))
    return {
        "enabled": settings.msrc_sync_enabled,
        "documents": docs,
        "fix_rows": db.scalar(select(func.count()).select_from(MsrcFix)) or 0,
        "latest_release": latest.isoformat() + "Z" if latest else None,
        "last_fetched_at": fetched.isoformat() + "Z" if fetched else None,
        "running": _state["running"],
        "last_error": _state["last_error"],
        "months": settings.msrc_months,
    }


def start_scheduler() -> None:
    """Background sync: shortly after start, then every msrc_sync_hours."""

    def loop():
        time.sleep(20)
        while True:
            sync()
            time.sleep(max(1, settings.msrc_sync_hours) * 3600)

    threading.Thread(target=loop, name="msrc-sync", daemon=True).start()


# --- evaluation -------------------------------------------------------------------------------

@dataclass
class BuildCheck:
    status: str  # current | behind | unknown | no_data
    reason: str = ""
    host_version: str = ""
    products: list[str] = field(default_factory=list)
    latest_kb: str = ""
    latest_build: str = ""
    latest_release: str | None = None
    level_kb: str = ""
    level_release: str | None = None
    hotpatch: bool = False
    updates_behind: int = 0
    open_cves: int = 0
    critical_cves: int = 0
    exploited_cves: int = 0
    max_severity: str = ""
    max_cvss: float | None = None
    missing_kbs: list[dict] = field(default_factory=list)
    note: str = ""


def _iso(d: datetime | None) -> str | None:
    return d.date().isoformat() if d else None


def host_version(asset: Asset) -> tuple[int, int, int, int] | None:
    if asset.os_build and asset.os_build >= 10240 and asset.os_ubr is not None:
        return (10, 0, asset.os_build, asset.os_ubr)
    return _version(asset.os_kernel_version or "")


def _host_flags(asset: Asset) -> tuple[bool, bool, str]:
    itype = (asset.os_install_type or "").lower()
    is_server = itype.startswith("server") or "server" in (asset.os_caption or "").lower()
    return is_server, "core" in itype, (asset.os_arch or "").lower()


def matched_products(db: Session, asset: Asset, hv: tuple[int, int, int, int]) -> list[MsrcProduct]:
    pids = db.scalars(
        select(MsrcFix.product_id).where(MsrcFix.v1 == hv[0], MsrcFix.v2 == hv[1], MsrcFix.v3 == hv[2]).distinct()
    ).all()
    if not pids:
        return []
    is_server, is_core, arch = _host_flags(asset)
    out = []
    for p in db.scalars(select(MsrcProduct).where(MsrcProduct.product_id.in_(pids))):
        if p.is_server != is_server:
            continue
        if is_server and p.is_core != is_core:
            continue
        if not is_server and p.arch and arch and p.arch != arch:
            continue
        out.append(p)
    return out


def open_fixes(db: Session, asset: Asset) -> tuple[BuildCheck, list[MsrcFix]]:
    """The build check for one asset, plus the fix rows the host's build does not contain."""
    set_bypass(db)  # msrc_* tables are global reference data
    if not db.scalar(select(func.count()).select_from(MsrcDocument).where(MsrcDocument.status == "ok")):
        return BuildCheck(status="no_data", note="Microsoft security data has not been downloaded yet."), []
    hv = host_version(asset)
    if hv is None:
        return BuildCheck(status="unknown", note="The agent has not reported the exact build yet."), []
    check = BuildCheck(status="unknown", host_version=".".join(map(str, hv)))
    prods = matched_products(db, asset, hv)
    if not prods:
        check.note = ("Microsoft published no fixes for this exact Windows version in the downloaded period"
                      + (" (it is out of support)." if asset.is_eol else "."))
        return check, []
    check.products = sorted(p.name for p in prods)
    fixes = db.scalars(select(MsrcFix).where(
        MsrcFix.product_id.in_([p.product_id for p in prods]),
        MsrcFix.v1 == hv[0], MsrcFix.v2 == hv[1], MsrcFix.v3 == hv[2],
    )).all()
    regular = [f for f in fixes if f.subtype.lower() != HOTPATCH]
    if not regular:
        check.note = "Only hotpatch fixes are published for this build."
        return check, []
    rev = hv[3]
    exact_hotpatch = [f for f in fixes if f.subtype.lower() == HOTPATCH and f.v4 == rev]
    if exact_hotpatch:
        # Hotpatch-enrolled host: it carries that month's fixes without a regular build number.
        level_date = _kb_release(fixes, exact_hotpatch[0].kb) or min(f.release_date for f in exact_hotpatch if f.release_date)
        missing = [f for f in regular if f.release_date and f.release_date.date() > level_date.date()]
        check.hotpatch = True
        check.level_kb, check.level_release = exact_hotpatch[0].kb, _iso(level_date)
    else:
        missing = [f for f in regular if f.v4 > rev]
        level = max((f for f in regular if f.v4 <= rev), key=lambda f: f.v4, default=None)
        if level:
            check.level_kb, check.level_release = level.kb, _iso(_kb_release(regular, level.kb))
    latest = max(regular, key=lambda f: f.v4)
    check.latest_kb, check.latest_build = latest.kb, latest.fixed_build
    check.latest_release = _iso(_kb_release(regular, latest.kb))
    if not missing:
        check.status = "current"
        return check, []

    check.status = "behind"
    by_cve: dict[str, MsrcFix] = {}
    for f in missing:
        cur = by_cve.get(f.cve)
        if cur is None or SEVERITY_RANK.get(f.severity, 0) > SEVERITY_RANK.get(cur.severity, 0):
            by_cve[f.cve] = f
    check.open_cves = len(by_cve)
    check.critical_cves = sum(1 for f in by_cve.values() if f.severity == "critical")
    check.exploited_cves = sum(1 for f in by_cve.values() if f.exploited)
    check.max_severity = max((f.severity for f in by_cve.values()), key=lambda s: SEVERITY_RANK.get(s, 0), default="")
    scores = [f.cvss for f in by_cve.values() if f.cvss is not None]
    check.max_cvss = max(scores) if scores else None
    kbs: dict[str, dict] = {}
    for f in missing:
        k = kbs.setdefault(f.kb, {"kb": f.kb, "fixed_build": f.fixed_build, "cves": set(), "v4": f.v4})
        k["cves"].add(f.cve)
        k["v4"] = max(k["v4"], f.v4)
    for k in kbs.values():
        k["release_date"] = _kb_release(regular, k["kb"])
    ordered = sorted(kbs.values(), key=lambda k: k["v4"])
    check.updates_behind = len(ordered)
    check.missing_kbs = [{"kb": k["kb"], "fixed_build": k["fixed_build"], "release_date": _iso(k["release_date"]),
                          "cves": len(k["cves"])} for k in ordered]
    return check, missing


def _kb_release(fixes: list[MsrcFix], kb: str) -> datetime | None:
    """When a KB shipped. Microsoft revises older CVEs to point at newer KBs, so neither the earliest
    CVE date nor the document a row appears in is reliable. The CVEs a KB newly fixes are published
    the day it ships and are the majority, so take the most common CVE publication date (later on a tie)."""
    days = Counter(f.release_date.date() for f in fixes if f.kb == kb and f.release_date)
    if not days:
        return None
    day = max(days.items(), key=lambda kv: (kv[1], kv[0]))[0]
    return datetime(day.year, day.month, day.day)


def explain(db: Session, asset: Asset, check: BuildCheck) -> str:
    """Why the host is behind, comparing Microsoft's data with what Windows Update on the host says."""
    missing_kbs = {k["kb"] for k in check.missing_kbs}
    wu_missing = set(db.scalars(select(AssetMissingUpdate.kb).where(AssetMissingUpdate.asset_id == asset.id)).all())
    installed = set(db.scalars(select(AssetInstalledUpdate.kb).where(
        AssetInstalledUpdate.asset_id == asset.id, AssetInstalledUpdate.kb != "")).all())
    if check.latest_kb in installed and asset.reboot_pending:
        return "reboot_pending"
    if missing_kbs & wu_missing:
        return "consistent"
    if asset.wu_last_scan_status != "ok":
        return "wu_failing"
    if asset.is_eol:
        return "esu_only"
    cfg = asset.wu_config or {}
    scans = {s.get("source"): s.get("status") for s in cfg.get("scan_results", [])}
    if asset.wu_source == "wsus" and scans.get("microsoft_update") != "ok" and scans.get("windows_update") != "ok":
        return "wsus_not_approved"
    defer = int(cfg.get("defer_quality_days") or 0)
    if defer and check.latest_release:
        released = datetime.fromisoformat(check.latest_release)
        if utcnow() - released < timedelta(days=defer):
            return "deferred"
    if check.latest_kb in installed:
        return "reboot_pending"
    return "not_offered"


def evaluate_asset(db: Session, asset: Asset) -> BuildCheck:
    """Recompute the build check for one asset, store it, and keep its "os_build" finding in step.
    The finding is opened only when Windows Update on the host does not already report the
    update as missing (that case is already a missing_update finding), so nothing is counted twice."""
    prev_tenant, prev_bypass = db.info.get("tenant_id"), db.info.get("bypass_rls")
    try:
        check, _ = open_fixes(db, asset)  # reads global reference tables (switches to bypass)
        set_tenant(db, asset.tenant_id)   # everything below touches this asset's company only
        if check.status == "behind":
            check.reason = explain(db, asset, check)
        asset.msrc_status, asset.msrc_reason = check.status, check.reason
        asset.msrc_open_cves, asset.msrc_exploited = check.open_cves, check.exploited_cves
        asset.msrc = asdict(check) | {"checked_at": utcnow().isoformat() + "Z", "reason_text": REASONS.get(check.reason, "")}
        _sync_finding(db, asset, check)
        db.flush()
    finally:
        # Restore the caller's scope in the database session too, not only in db.info.
        if prev_bypass:
            set_bypass(db)
        else:
            set_tenant(db, prev_tenant)
    return check


def _sync_finding(db: Session, asset: Asset, check: BuildCheck) -> None:
    now = utcnow()
    f = db.scalar(select(Finding).where(Finding.asset_id == asset.id, Finding.type == "os_build", Finding.key == "os_build"))
    should_open = check.status == "behind" and check.reason != "consistent"
    if should_open:
        if f is None:
            f = Finding(tenant_id=asset.tenant_id, asset_id=asset.id, type="os_build", key="os_build",
                        first_seen_at=now, status="open", reopened_count=0)
            db.add(f)
        elif f.status == "fixed":
            f.status, f.fixed_at = "open", None
            f.reopened_count = (f.reopened_count or 0) + 1
        f.title = (f"Behind the latest Windows security update {check.latest_kb} ({check.latest_release}): "
                   f"{check.updates_behind} update(s), {check.open_cves} CVEs")
        f.severity = check.max_severity or "unspecified"
        f.last_seen_at = now
        f.details = {"kb": check.latest_kb, "fixed_build": check.latest_build, "host_version": check.host_version,
                     "reason": check.reason, "missing_kbs": check.missing_kbs[:24], "exploited_cves": check.exploited_cves,
                     "source": "msrc"}
    elif f is not None and f.status in ("open", "risk_accepted"):
        f.status, f.fixed_at = "fixed", now


def reevaluate_all() -> int:
    """After new Microsoft data: re-check every asset in every company."""
    n = 0
    with SessionLocal() as db:
        set_bypass(db)
        for asset in db.scalars(select(Asset)).all():
            evaluate_asset(db, asset)
            n += 1
        db.commit()
    return n
