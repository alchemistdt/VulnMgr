# VulnMgr

Agent-based vulnerability management for Windows fleets: a read-only agent on each host reports
missing KBs, patch level, end-of-support status and installed software to a multi-company web panel.

| Part | Stack | Folder |
|---|---|---|
| Agent (`vmagent.exe`) | Go: current Go for Win10/11 + Server 2016+, Go 1.20.14 for Win7 / 8.1 / 2008 R2 / 2012 R2 | `agent/` |
| Server | Python 3.12, FastAPI, SQLAlchemy, Alembic, PostgreSQL (SQLite for local dev) | `server/` |
| Panel | React 18, React Router 7, Vite 8, TypeScript | `web/` |
| Deployment | Docker Compose: PostgreSQL + app + Caddy, private CA | `deploy/` |

Docs: [architecture](docs/ARCHITECTURE.md) · [agent protocol](docs/AGENT_PROTOCOL.md) · [deploying to the Linux VM](docs/DEPLOY.md)

## Local development (Windows)

```powershell
# 1. Server (first time)
cd server
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m alembic upgrade head
.venv\Scripts\python.exe scripts\dev_seed.py     # demo company + test users -> server\data\dev-credentials.txt

# 2. Panel
cd ..\web
npm ci
npm run build                                    # or: npm run dev  (http://localhost:5173, proxies /api)

# 3. Agent (needs Go, plus: go install golang.org/dl/go1.20.14@latest; go1.20.14 download)
cd ..\agent
.\build.ps1 -Version 0.1.0                       # -> agent\dist\*.exe

# 4. Run the server: http://127.0.0.1:8000
cd ..\server
.venv\Scripts\python.exe run_dev.py
```

Try the agent without installing it:

```powershell
agent\dist\vmagent-windows-amd64.exe scan --out scan.json            # collect only, prints nothing to the server
agent\dist\vmagent-windows-amd64.exe run --once --data-dir .\agentdata --server http://127.0.0.1:8000 --key <enrollment key>
```

To deploy, open **Deploy agents** in the panel and download **`vmagent-setup-<company>.exe`**. It is one installer for every
supported Windows (7 SP1 / 2008 R2 up to 11 / 2025, 32- or 64-bit), with the company key already inside. It detects the
host, installs the matching agent (modern or legacy, 64- or 32-bit) and enrolls it. You can double-click it, or run
`--quiet` from GPO, Intune, SCCM or an RMM. The page also has a 7–8 line PowerShell script that fetches and runs the same
installer. Separate keys and the individual agent builds are under **Advanced**.

`agent\build.ps1` builds the three agents and then `vmagent-setup.exe` (Go 1.20, 32-bit, so it starts on every supported
Windows). The installer embeds the three agents, gzip-compressed, plus an `asInvoker` manifest. The manifest is generated
by `agent\tools\mksyso`; without it, Windows installer detection would force elevation on any 32-bit "*setup*.exe".

## Testing with VirtualBox VMs (lab mode)

```powershell
cd server
.venv\Scripts\python.exe run_dev.py --lab
```

| Listener | Address | Used by |
|---|---|---|
| Panel (http) | `http://192.168.100.4:8000`, or `http://10.0.2.2:8000` from a NAT VM | browsers |
| Agents (https) | `https://192.168.100.4:8443` | installers, the script, agents |

Lab mode creates a lab CA once (`server/data/lab-pki/`) and a server certificate for every IPv4 of this PC, plus 10.0.2.2 and
localhost. Installers downloaded in lab mode point to `https://<this PC's main IPv4>:8443` and trust only the lab CA, so the
VM needs no certificate import. In the VM, open the panel, download the installer, and double-click it.

- A **NAT** VM reaches the host through VirtualBox, so no firewall rule is needed. Traffic over the **host-only** adapter
  (192.168.56.1) and from other LAN devices goes through Windows Firewall.
- If this PC's Wi-Fi address changes, installed lab agents lose the server. For NAT-only testing, pin the stable address:
  `$env:VM_LAB_HOST = '10.0.2.2'` before starting. Installers then work in NAT VMs only.
- An unsigned installer downloaded in the VM may trigger SmartScreen ("More info" → "Run anyway") until code signing is in place.

## Agent commands

| Command | What it does |
|---|---|
| `install [--server URL] [--key KEY] [--ca-file PEM] [--proxy URL]` | Copies itself to `C:\Program Files\VulnMgr`, locks down `C:\ProgramData\VulnMgr` (SYSTEM + Administrators only), enrolls, registers and starts the `VulnMgrAgent` service (delayed auto-start, restart on failure). Re-running it upgrades in place. |
| `uninstall [--keep-data]` | Tells the server, stops and removes the service and files. |
| `status` | Service state, enrollment, last heartbeat / scan / upload. |
| `scan [--no-wu] [--out FILE]` | One local inventory as JSON; nothing is sent. |
| `run [--once] [--data-dir DIR]` | Foreground mode for troubleshooting. |

## Status (MVP, December 2026)

Done and tested:
- Agent: OS/build/UBR, Windows Update Agent search (configured source, plus Microsoft Update on WSUS hosts), update history + QFE, pending reboot, WU policy, software (HKLM 64/32, loaded user hives, AppX, Office C2R), Ed25519 signed requests, offline queue, Windows service, embedded per-company config.
- Server: multi-company with RLS, enrollment keys, agent protocol with replay/skew/gzip-bomb protection, finding lifecycle (open → fixed → reopened, failed scans never close findings), EOL table, argon2 + TOTP + lockout + audit log. 24 tests.
- Panel: dashboard, assets, asset detail, missing updates and software across the fleet, agents, deploy, users, audit, companies, account / 2FA.

Not yet verified: `install` as a service (needs an elevated prompt), the legacy build on a real Win7/2012 R2 host, and PostgreSQL RLS (it runs on the VM; tests here use SQLite).

Next phases: outdated-app detection (winget catalog), CVE enrichment (MSRC FixedBuild, NVD/CVE v5, KEV, EPSS), SLAs and exceptions, reports, code signing.
"# VulnMgr" 
