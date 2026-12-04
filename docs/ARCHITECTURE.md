# Architecture

```
 Windows hosts                          Linux VM (Docker Compose)
┌───────────────────────┐  HTTPS      ┌──────────────────────────────────────────────┐
│ vmagent.exe (service) │  outbound   │ Caddy :443 ── TLS from private CA            │
│  read-only collectors │ ──────────► │   │                                          │
│  Ed25519 identity     │  signed     │ app (FastAPI, uvicorn, 1 process)            │
│  offline queue        │  requests   │   /agent/v1/*  enroll, heartbeat, inventory  │
└───────────────────────┘             │   /api/v1/*    panel API (session + CSRF)    │
                                      │   /*           React panel (static)          │
 Browsers ──────── HTTPS ───────────► │   │                                          │
                                      │ PostgreSQL 17 (internal network only)        │
                                      │   Row-Level Security per company             │
                                      └──────────────────────────────────────────────┘
```

## Security decisions

| Decision | Why |
|---|---|
| Agent is read-only; the protocol has no remote command execution | A compromised server must not mean code execution on every host. `scan_now` only triggers the built-in scan. |
| Enrollment key → per-host Ed25519 key pair | The key in the exe is not secret; it can only create agents in one company. The server stores only public keys, so a database leak cannot be used to impersonate agents. |
| Signed requests with timestamp ±300 s and a nonce | Integrity, replay protection; the server returns its clock so skewed legacy hosts self-correct. |
| Agent pins the private CA (embedded `ca_pem`) | A corporate TLS-inspection proxy or a rogue CA in the Windows store cannot read or alter agent traffic. |
| Two isolation layers per company: app filters + PostgreSQL RLS (`FORCE`, non-superuser app role) | A forgotten `WHERE tenant_id` returns nothing instead of another company's data. |
| 404 (not 403) across companies | Company and asset IDs cannot be probed. |
| Agent data treated as untrusted | Length/count limits on every field, bounded gzip decompression, React escaping, strict CSP (no inline scripts). |
| argon2id, TOTP with step replay protection, per-account lockout, per-IP rate limit, SameSite=Strict cookie + CSRF header, audit log | Standard panel hardening; the panel is a map of every vulnerable host. |
| `ProgramData\VulnMgr` ACL: SYSTEM + Administrators only | Protects the agent private key, config and queue from local users. |
| Quoted service path, delayed auto-start, recovery actions | No unquoted-service-path privilege escalation; no boot contention; self-healing. |

## Detection rules

- **Missing updates** come from the Windows Update Agent API (`IsInstalled=0 and IsHidden=0 and Type='Software'`).
  On WSUS-managed hosts the agent also searches Microsoft Update directly (when policy allows) and records which source reported each update.
- **Required** = classification *Security Updates* or *Critical Updates*, matched by **GUID** (names are localized), excluding optional previews (`BrowseOnly`) and drivers.
  Only required updates become findings.
- **Findings** open and close only from scans with status `ok`. A failed or timed-out scan keeps the previous state.
  An inventory older than the last processed one is stored as `superseded` and ignored.
- **End of support** comes from `server/app/services/oslifecycle.py` (build + edition + installation type).
  An EOL host is never "compliant", even with 0 missing updates.
- **Reboot pending** = CBS `RebootPending` or WU `RebootRequired`. `PendingFileRenameOperations` is reported but not counted.

## Data model (main tables)

`tenants`, `users`, `sessions`, `enrollment_keys`, `assets`, `agents`, `asset_missing_updates`, `asset_installed_updates`,
`asset_software`, `findings`, `inventory_reports` (last 10 raw gzip reports per asset, for re-processing), `audit_log` (no foreign keys, so it survives deletions).

## Scale notes (1000+ assets)

One heartbeat per agent every 15 minutes (±10% jitter) is about 1.1 requests/second for 1000 agents.
One inventory per day of roughly 10–50 KiB compressed, processed in the request (about 50–200 ms).
One uvicorn process is deliberate: the nonce cache and rate limiters are in-process. Before running several replicas, move them to Redis or PostgreSQL.
