"""Agent endpoints (docs/AGENT_PROTOCOL.md). Everything an agent sends is untrusted."""
from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import logging
import re
import time
import uuid
import zlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..agent_schemas import EnrollIn, HeartbeatIn, InventoryIn
from ..audit import audit
from ..config import settings
from ..db import SessionLocal, set_bypass, set_tenant, utcnow
from ..models import Agent, Asset, EnrollmentKey, InventoryReport, Tenant
from ..security import parse_enrollment_key, secret_matches
from ..services import agent_builds, deploy, ingest
from ..services.ratelimit import agent_nonces, download_ip_limiter, enroll_ip_limiter

router = APIRouter(prefix="/agent/v1", tags=["agent"])
log = logging.getLogger("vulnmgr.agent")

MAX_SKEW_SEC = 300
SMALL_BODY = 64 * 1024
_NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")


def agent_error(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message})


def agent_config(tenant: Tenant) -> dict:
    return {
        "heartbeat_interval_sec": tenant.heartbeat_interval_sec or settings.heartbeat_interval_sec,
        "scan_interval_sec": tenant.scan_interval_sec or settings.scan_interval_sec,
        "wu_online_scan": bool(tenant.wu_online_scan),
    }


@dataclass
class SignedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    ip: str


async def _read_body(request: Request, limit: int) -> bytes:
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > limit:
                raise agent_error(413, "payload_too_large", f"Body exceeds {limit} bytes")
        except ValueError:
            raise agent_error(400, "invalid_payload", "Bad Content-Length") from None
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise agent_error(413, "payload_too_large", f"Body exceeds {limit} bytes")
    return bytes(buf)


async def _signed(request: Request, limit: int) -> SignedRequest:
    body = await _read_body(request, limit)
    return SignedRequest(
        method=request.method,
        path=request.url.path,
        headers={k.lower(): v for k, v in request.headers.items()},
        body=body,
        ip=request.client.host if request.client else "",
    )


def _decompress(body: bytes, encoding: str, limit: int) -> bytes:
    encoding = (encoding or "").strip().lower()
    if encoding in ("", "identity"):
        if len(body) > limit:
            raise agent_error(413, "payload_too_large", "Inventory too large")
        return body
    if encoding != "gzip":
        raise agent_error(400, "invalid_payload", f"Unsupported Content-Encoding {encoding!r}")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(body, limit + 1)  # bounded: protects against gzip bombs
    except zlib.error:
        raise agent_error(400, "invalid_payload", "Invalid gzip data") from None
    if len(out) > limit or d.unconsumed_tail:
        raise agent_error(413, "payload_too_large", "Decompressed inventory too large")
    if not d.eof:
        raise agent_error(400, "invalid_payload", "Truncated gzip data")
    return out


def verify_agent(db: Session, req: SignedRequest) -> Agent:
    """Authenticate a signed agent request and scope the session to the agent's company."""
    h = req.headers
    agent_id, ts, nonce, sig = h.get("x-vm-agent"), h.get("x-vm-timestamp"), h.get("x-vm-nonce"), h.get("x-vm-signature")
    if not (agent_id and ts and nonce and sig):
        raise agent_error(401, "bad_signature", "Missing signature headers")
    try:
        ts_int = int(ts)
    except ValueError:
        raise agent_error(401, "bad_signature", "Bad timestamp") from None
    if abs(time.time() - ts_int) > MAX_SKEW_SEC:
        raise agent_error(401, "clock_skew", "Request timestamp outside the allowed window")
    if not _NONCE_RE.match(nonce):
        raise agent_error(401, "bad_signature", "Bad nonce")
    try:
        aid = uuid.UUID(agent_id)
    except ValueError:
        raise agent_error(401, "unknown_agent", "Unknown agent") from None

    set_bypass(db)  # the agent's company is not known until the agent row is loaded
    agent = db.get(Agent, aid)
    if agent is None:
        raise agent_error(401, "unknown_agent", "Unknown agent")
    if agent.status != "active":
        raise agent_error(401, "agent_revoked", "This agent has been revoked")

    canonical = "\n".join(
        ["VMSIG1", req.method, req.path, ts, nonce, hashlib.sha256(req.body).hexdigest()]
    ).encode()
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(agent.public_key))
        pub.verify(base64.b64decode(sig, validate=True), canonical)
    except (InvalidSignature, ValueError, binascii.Error):
        raise agent_error(401, "bad_signature", "Signature verification failed") from None
    if not agent_nonces.check_and_add(f"{agent.id}:{nonce}"):
        raise agent_error(401, "replay", "Nonce already used")

    set_tenant(db, agent.tenant_id)
    tenant = db.get(Tenant, agent.tenant_id)
    if tenant is None or not tenant.is_active:
        raise agent_error(401, "agent_revoked", "Company is disabled")
    return agent


# --- enroll -----------------------------------------------------------------------

@router.post("/enroll", status_code=201)
async def enroll(request: Request):
    ip = request.client.host if request.client else ""
    if not enroll_ip_limiter.allow(ip):
        raise agent_error(429, "rate_limited", "Too many enrollment attempts")
    body = await _read_body(request, SMALL_BODY)
    try:
        req = EnrollIn.model_validate_json(body)
    except ValidationError:
        raise agent_error(400, "invalid_payload", "Invalid enrollment request") from None
    return await run_in_threadpool(_do_enroll, req, ip)


def check_enrollment_key(db: Session, full_key: str) -> tuple[EnrollmentKey, Tenant]:
    """Validate an enrollment key (used by enrollment and by the install-script download)
    and scope the session to its company."""
    parsed = parse_enrollment_key(full_key)
    if parsed is None:
        raise agent_error(401, "invalid_enrollment_key", "Invalid enrollment key")
    key_id, secret = parsed
    set_bypass(db)
    ek = db.scalar(select(EnrollmentKey).where(EnrollmentKey.key_id == key_id))
    if ek is None or not secret_matches(secret, ek.secret_hash):
        raise agent_error(401, "invalid_enrollment_key", "Invalid enrollment key")
    tenant = db.get(Tenant, ek.tenant_id)
    now = utcnow()
    if tenant is None or not tenant.is_active:
        raise agent_error(401, "invalid_enrollment_key", "Invalid enrollment key")
    if ek.revoked_at is not None:
        raise agent_error(401, "enrollment_key_revoked", "Enrollment key was revoked")
    if ek.expires_at is not None and ek.expires_at <= now:
        raise agent_error(401, "enrollment_key_expired", "Enrollment key has expired")
    if ek.max_agents is not None and ek.use_count >= ek.max_agents:
        raise agent_error(401, "enrollment_key_exhausted", "Enrollment key reached its agent limit")
    set_tenant(db, tenant.id)
    return ek, tenant


def _do_enroll(req: EnrollIn, ip: str) -> dict:
    try:
        pub_raw = base64.b64decode(req.public_key, validate=True)
        Ed25519PublicKey.from_public_bytes(pub_raw)
    except (ValueError, binascii.Error):
        raise agent_error(400, "invalid_payload", "Invalid public key") from None

    with SessionLocal() as db:
        ek, tenant = check_enrollment_key(db, req.enrollment_key)
        now = utcnow()
        host = req.host
        asset = None
        if host.machine_guid and host.smbios_uuid:
            # Same Windows install on the same hardware/VM = reinstall: keep the asset and its history.
            asset = db.scalar(
                select(Asset).where(
                    Asset.tenant_id == tenant.id,
                    Asset.machine_guid == host.machine_guid,
                    Asset.smbios_uuid == host.smbios_uuid,
                )
            )
        reused = asset is not None
        if asset is None:
            asset = Asset(
                tenant_id=tenant.id, hostname=host.hostname, domain=host.domain,
                os_caption=host.os_caption, os_name=host.os_caption.removeprefix("Microsoft "),
                os_build=int(host.os_build) if host.os_build.isdigit() else None,
                machine_guid=host.machine_guid, smbios_uuid=host.smbios_uuid, first_seen_at=now,
            )
            db.add(asset)
            db.flush()
        else:
            for old in db.scalars(select(Agent).where(Agent.asset_id == asset.id, Agent.status == "active")):
                old.status, old.revoked_at = "revoked", now

        agent = Agent(
            tenant_id=tenant.id, asset_id=asset.id, public_key=base64.b64encode(pub_raw).decode(),
            agent_version=req.agent_version, agent_build=req.agent_build, enrollment_key_id=ek.id,
            status="active", enrolled_at=now, last_seen_at=now, last_ip=ip,
        )
        db.add(agent)
        ek.use_count += 1
        ek.last_used_at = now
        db.flush()
        audit(db, "agent.enrolled", tenant_id=tenant.id, actor="agent", actor_name=host.hostname,
              target_type="asset", target_id=asset.id, ip=ip,
              details={"agent_id": str(agent.id), "enrollment_key": ek.name, "reinstall": reused,
                       "agent_version": req.agent_version, "agent_build": req.agent_build})
        db.commit()
        return {"agent_id": str(agent.id), "asset_id": str(asset.id), "tenant_name": tenant.name,
                "config": agent_config(tenant)}


# --- heartbeat ----------------------------------------------------------------------

@router.post("/heartbeat")
async def heartbeat(request: Request):
    sreq = await _signed(request, SMALL_BODY)
    return await run_in_threadpool(_do_heartbeat, sreq)


def _do_heartbeat(sreq: SignedRequest) -> dict:
    with SessionLocal() as db:
        agent = verify_agent(db, sreq)
        try:
            hb = HeartbeatIn.model_validate_json(sreq.body or b"{}")
        except ValidationError:
            raise agent_error(400, "invalid_payload", "Invalid heartbeat") from None
        now = utcnow()
        agent.last_seen_at, agent.last_ip = now, sreq.ip
        agent.agent_version = hb.agent_version or agent.agent_version
        agent.agent_build = hb.agent_build or agent.agent_build
        agent.uptime_sec = hb.uptime_sec
        agent.queued_reports = hb.queued_reports
        if hb.last_scan_at:
            agent.last_scan_at = hb.last_scan_at
            agent.last_scan_status = hb.last_scan_status
        scan_now = agent.scan_requested
        agent.scan_requested = False
        tenant = db.get(Tenant, agent.tenant_id)
        db.commit()
        return {"server_time": int(time.time()), "config": agent_config(tenant), "scan_now": scan_now}


# --- inventory ----------------------------------------------------------------------

@router.post("/inventory", status_code=202)
async def inventory(request: Request):
    sreq = await _signed(request, settings.max_inventory_compressed)
    encoding = request.headers.get("content-encoding", "")
    return await run_in_threadpool(_do_inventory, sreq, encoding)


def _do_inventory(sreq: SignedRequest, encoding: str) -> dict:
    t0 = time.monotonic()
    with SessionLocal() as db:
        agent = verify_agent(db, sreq)
        raw = _decompress(sreq.body, encoding, settings.max_inventory_decompressed)
        try:
            inv = InventoryIn.model_validate_json(raw)
        except ValidationError as e:
            err = e.errors()[0]
            where = ".".join(str(p) for p in err.get("loc", ()))
            raise agent_error(400, "invalid_payload", f"{where}: {err.get('msg', 'invalid')}"[:300]) from None
        if inv.schema_ != 1:
            raise agent_error(400, "invalid_payload", f"Unsupported inventory schema {inv.schema_}")

        now = utcnow()
        asset = db.get(Asset, agent.asset_id)
        payload = sreq.body if encoding.strip().lower() == "gzip" else gzip.compress(raw)
        report = InventoryReport(
            tenant_id=agent.tenant_id, asset_id=asset.id, agent_id=agent.id, received_at=now,
            collected_at=inv.collected_at, schema_version=inv.schema_, size_compressed=len(payload),
            size_raw=len(raw), payload=payload, scan_duration_ms=inv.duration_ms,
        )
        agent.last_seen_at, agent.last_ip = now, sreq.ip

        if asset.last_inventory_at and inv.collected_at <= asset.last_inventory_at:
            # An older report arriving late must not roll the host's state backwards.
            report.status = "superseded"
        else:
            try:
                summary = ingest.process(db, agent, asset, inv, now)
                report.status, report.wu_status = "processed", summary["wu_status"]
            except Exception as exc:  # keep the raw report so it can be re-processed after a fix
                log.exception("inventory processing failed for asset %s", asset.id)
                db.rollback()
                agent = db.get(Agent, agent.id)
                agent.last_seen_at, agent.last_ip = now, sreq.ip
                report.status, report.error = "failed", f"{type(exc).__name__}: {exc}"[:2000]

        report.processing_ms = int((time.monotonic() - t0) * 1000)
        db.add(report)
        db.flush()
        old = db.scalars(
            select(InventoryReport.id)
            .where(InventoryReport.asset_id == report.asset_id)
            .order_by(InventoryReport.received_at.desc())
            .offset(settings.inventory_retention)
        ).all()
        if old:
            db.execute(delete(InventoryReport).where(InventoryReport.id.in_(old)))
        db.commit()
        return {"report_id": str(report.id), "status": report.status}


# --- install-script download ----------------------------------------------------------

@router.get("/download")
async def download(request: Request, build: str = "", os: str = "", arch: str = ""):
    """Used by the PowerShell install script: the enrollment key in X-VM-Enrollment-Key
    authorizes the download of that company's stamped agent. The key travels in a header,
    not the URL, so it does not end up in proxy or web server access logs.
    Without `build`, the build is picked from the host's `os` version and `arch`."""
    ip = request.client.host if request.client else ""
    if not download_ip_limiter.allow(ip):
        raise agent_error(429, "rate_limited", "Too many downloads; try again in a minute")
    build = deploy.pick_build(build[:16], os[:32], arch[:32])
    if build not in agent_builds.BUILDS:
        raise agent_error(400, "invalid_payload", "Unknown build")
    key = request.headers.get("x-vm-enrollment-key", "")
    return await run_in_threadpool(_do_download, key, build, ip)


def _do_download(full_key: str, build: str, ip: str) -> Response:
    with SessionLocal() as db:
        ek, tenant = check_enrollment_key(db, full_key)
        try:
            data = agent_builds.stamp(build, deploy.agent_embed_config(tenant, full_key))
        except agent_builds.BuildError as e:
            raise agent_error(404, "build_unavailable", str(e)) from None
        audit(db, "agent.downloaded", tenant_id=tenant.id, actor="installer", actor_name=ip,
              target_type="enrollment_key", target_id=ek.id, ip=ip,
              details={"build": build, "key": ek.name, "via": "install_script"})
        db.commit()
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="vmagent.exe"',
                 "X-VM-SHA256": hashlib.sha256(data).hexdigest()},
    )


# --- unenroll -----------------------------------------------------------------------

@router.post("/unenroll")
async def unenroll(request: Request):
    sreq = await _signed(request, SMALL_BODY)
    return await run_in_threadpool(_do_unenroll, sreq)


def _do_unenroll(sreq: SignedRequest) -> dict:
    with SessionLocal() as db:
        agent = verify_agent(db, sreq)
        agent.status, agent.revoked_at = "uninstalled", utcnow()
        audit(db, "agent.uninstalled", tenant_id=agent.tenant_id, actor="agent", target_type="asset",
              target_id=agent.asset_id, ip=sreq.ip, details={"agent_id": str(agent.id)})
        db.commit()
        return {"ok": True}
