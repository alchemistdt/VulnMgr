# Agent ↔ Server Protocol (v1)

All agent traffic is **outbound HTTPS from the agent**. The agent never listens on a port.
Plain `http://` is accepted by the agent only for loopback addresses (local development).

## 1. Identity model

| Credential | Where it lives | What it can do |
|---|---|---|
| **Enrollment key** `vmk_<keyid>_<secret>` | Embedded in the downloaded exe, or passed with `--key` | Only `POST /agent/v1/enroll` for **one company**. Revocable, optional expiry and max-agents. Not a secret: anyone with the exe can extract it. |
| **Agent key pair** (Ed25519) | Generated on the host at enrollment. The private key is stored in `C:\ProgramData\VulnMgr\agent.key` (ACL: SYSTEM + Administrators). The server stores only the public key. | Signs every request after enrollment. |

A leaked enrollment key lets someone add fake hosts to that company, but never read data.
A leaked server database does not let anyone impersonate agents, because it holds no private keys.

## 2. Request signing

Every request after enrollment carries:

```
X-VM-Agent:     <agent_id uuid>
X-VM-Timestamp: <unix seconds>
X-VM-Nonce:     <32 hex chars, random per request>
X-VM-Signature: base64(ed25519_sign(private_key, canonical))
```

```
canonical = "VMSIG1\n" + METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + hex(sha256(raw_body_bytes))
```

- `PATH` is the URL path only, e.g. `/agent/v1/inventory`, with no query string.
- `raw_body_bytes` are the bytes exactly as sent, i.e. **after** gzip if `Content-Encoding: gzip` is set.
- The server rejects timestamps outside ±300 s (`clock_skew`) and nonces it has already seen (`replay`).
- Every agent response carries `X-VM-Server-Time: <unix seconds>`. On `clock_skew` the agent stores the offset and retries once.

Errors are returned as `{"detail": {"code": "<code>", "message": "<text>"}}`.
Codes: `invalid_enrollment_key`, `enrollment_key_revoked`, `enrollment_key_expired`, `enrollment_key_exhausted`,
`unknown_agent`, `agent_revoked`, `bad_signature`, `clock_skew`, `replay`, `payload_too_large`, `invalid_payload`.
On `agent_revoked` the agent stops reporting.

## 3. Endpoints

### `POST /agent/v1/enroll` (unsigned)
```json
{
  "enrollment_key": "vmk_ab12cd34_…",
  "public_key": "<base64 32-byte ed25519 public key>",
  "agent_version": "0.1.0",
  "agent_build": "modern | legacy",
  "host": { "hostname": "PC-01", "domain": "corp.local", "machine_guid": "…", "smbios_uuid": "…",
            "os_caption": "Microsoft Windows 11 Pro", "os_build": "26100" }
}
```
Response `201`:
```json
{ "agent_id": "uuid", "asset_id": "uuid", "tenant_name": "Acme",
  "config": { "heartbeat_interval_sec": 900, "scan_interval_sec": 86400, "wu_online_scan": true } }
```
If the same company already has an asset with the same `machine_guid` + `smbios_uuid`, that asset is reused
(reinstall case) and the previous agent credential is revoked.

### `POST /agent/v1/heartbeat` (signed)
```json
{ "agent_version": "0.1.0", "agent_build": "modern", "uptime_sec": 12345,
  "last_scan_at": "2026-12-04T09:12:00Z", "last_scan_status": "ok", "queued_reports": 0 }
```
Response `200`:
```json
{ "server_time": 1796380000,
  "config": { "heartbeat_interval_sec": 900, "scan_interval_sec": 86400, "wu_online_scan": true },
  "scan_now": false }
```
`scan_now` only asks the agent to run its own built-in read-only scan. The protocol has **no remote command execution**.

### `POST /agent/v1/inventory` (signed, `Content-Encoding: gzip`)
The body is the inventory document, schema v1 (see `agent/internal/collect/types.go`).
Limits: 8 MiB compressed, 64 MiB decompressed. Response `202` `{"report_id": "uuid"}`.

### `GET /agent/v1/download` (enrollment key in header)
Used by the PowerShell install script. The header `X-VM-Enrollment-Key: vmk_…` authorizes the download.
It is a header, not a URL parameter, so the key does not end up in proxy or access logs.
With no query it returns the universal installer (`vmagent-setup.exe`), which detects the host itself.
Optional query: `os=<[Environment]::OSVersion.Version>` and `arch=<PROCESSOR_ARCHITECTURE><PROCESSOR_ARCHITEW6432>`. With
those, the server returns the agent directly: `modern` (major version ≥ 10), `legacy` (older) or `legacy-386` (32-bit
Windows). `build=setup|modern|legacy|legacy-386` forces a choice. Returns the company-stamped exe with `X-VM-SHA256`.
Same key rules as enroll; rate-limited per IP; audited.

### `POST /agent/v1/unenroll` (signed)
Sent by `vmagent.exe uninstall`. Marks the agent as uninstalled. Best effort.

## 4. Inventory semantics the server relies on

- `windows_update.scans[]`: each scan has `status` `ok | error | timeout | skipped`.
  Missing-update findings are opened and closed **only from scans with `status = ok`**.
  A failed scan never closes findings, because "could not check" is not the same as "patched".
- Update classification is matched on the **category GUID**, not the name, because names are localized on non-English Windows.
- `reboot.reasons`: `cbs` and `windows_update` mean an installed patch is waiting for a reboot.
  `file_rename` is noisy (many installers set it), so it is shown but not counted as a patch reboot.
