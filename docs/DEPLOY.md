# Deploying the test server (Linux VM)

Target: Ubuntu Server LTS VM, 4 vCPU / 8 GB RAM / 100 GB disk (enough for testing and roughly 1000 assets).

## 1. Prepare the VM

```bash
# Docker Engine + Compose plugin: https://docs.docker.com/engine/install/ubuntu/
sudo apt-get update && sudo apt-get install -y ca-certificates curl git openssl
# Give the VM a static IP and a DNS name (or hosts-file entries on test machines), e.g. vulnmgr.lab.local
# Firewall: allow 443 (and 80 for the redirect) from the lab network only.
```

## 2. Get the code and configure

```bash
git clone <your repo> vulnmgr && cd vulnmgr/deploy
cp .env.example .env
# Fill .env: VM_PUBLIC_URL=https://vulnmgr.lab.local and three secrets from `openssl rand -hex 32`
chmod 600 .env
bash pki/make-ca.sh vulnmgr.lab.local 10.0.0.10      # DNS name + VM IP
```

Move `pki/out/ca.key` somewhere offline once the certificate is issued. Anyone with it can impersonate the server to agents.

## 3. Agent builds

Build on the Windows dev machine (`agent\build.ps1`) and copy `agent\dist\*.exe` into `deploy/agent_builds/` on the VM.

## 4. Start

```bash
docker compose up -d --build
docker compose ps                                     # all healthy/running
docker compose exec app python -m app.cli create-user --email you@example.com --role platform_admin
docker compose exec app python -m app.cli create-tenant "Acme Ltd"
```

Open `https://vulnmgr.lab.local`. Import `pki/out/ca.crt` into the Trusted Root store of admin workstations to remove the browser warning.
Agents need no import: downloaded agents carry the CA and trust only it.

## 5. First agent

In the panel open **Companies → Acme Ltd → Deploy agents** and click **Download vmagent-setup-acme-ltd.exe**.
This one installer works on every supported Windows (7 SP1 / 2008 R2 up to 11 / 2025, 32- or 64-bit).
It reads the real Windows version and CPU, unpacks the matching agent (modern for Windows 10/11 and Server 2016+, legacy for
older systems, 32-bit where needed), writes the company config into it, and runs its install. The company's enrollment key is
created automatically and is already inside the installer.

| How | Command |
|---|---|
| One host | double-click, accept the UAC prompt (the window stays open to show the result) |
| GPO / Intune / SCCM / RMM | `vmagent-setup-acme-ltd.exe --quiet` as Administrator or SYSTEM; exit code 0 = success |
| Check a host first | `vmagent-setup-acme-ltd.exe detect` (shows what it would install; no admin needed) |
| Remove | `vmagent-setup-acme-ltd.exe uninstall` |

If your tools take scripts rather than files, the page also has a 7–8 line PowerShell script that downloads the same
installer from the server (key in a request header) and runs it. With a private CA, one line of it pins the CA thumbprint,
so hosts that do not trust the lab CA can still download it while any other certificate is refused.
Running the installer or the script again on a host upgrades the agent in place.

```powershell
"C:\Program Files\VulnMgr\vmagent.exe" status
Get-Content C:\ProgramData\VulnMgr\logs\agent.log -Tail 20
```

The asset appears within a minute; the first full scan follows within about a minute after that.
If the installer or script leaks, click **Rotate key**: old copies stop working for new installs, and installed agents keep reporting.
Separate keys (per site, with an agent limit or an expiry) are under **Advanced** on the same page.

## 6. Verify tenant isolation on PostgreSQL (once)

```bash
docker compose exec db psql -U postgres -d vulnmgr -c "select rolname, rolsuper, rolbypassrls from pg_roles where rolname='vulnmgr_app';"
# expect: vulnmgr_app | f | f
docker compose exec db psql -U postgres -d vulnmgr -c "select relname, relrowsecurity, relforcerowsecurity from pg_class where relname in ('assets','findings','agents');"
# expect t | t for every row
docker compose exec -e PGPASSWORD="$(grep VM_DB_APP_PASSWORD .env | cut -d= -f2)" db \
  psql -h localhost -U vulnmgr_app -d vulnmgr -c "select count(*) from assets;"
# expect 0: with no company set for the session, RLS hides every row
```

## Operations

| Task | Command |
|---|---|
| Logs | `docker compose logs -f app` |
| Upgrade | `git pull && docker compose up -d --build` (migrations run on start) |
| Backup | `docker compose exec db pg_dump -U postgres -Fc vulnmgr > vulnmgr-$(date +%F).dump`, and keep `.env` (VM_SECRET_KEY) with it |
| Restore | `docker compose exec -T db pg_restore -U postgres -d vulnmgr --clean < file.dump` |
| New server certificate | `bash pki/make-ca.sh <name> <ip>` (needs ca.key back temporarily), then `docker compose restart proxy` |

## Before exposing it to other companies' networks

- Code-sign the agent. Stamping currently edits the exe, so signed builds need the config moved to the signature's unauthenticated attributes.
- Expose only `/agent/v1/*` publicly, for example on a separate hostname; keep the panel behind a VPN or an IP allowlist.
- Make 2FA mandatory for platform admins.
- Off-host backups, plus monitoring of `/healthz`.
