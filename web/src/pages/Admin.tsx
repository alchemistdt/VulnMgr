import { FormEvent, useState } from "react";
import { Link } from "react-router";
import { AgentBuild, AgentInfo, api, AuditRow, EnrollmentKey, MsrcStatus, Page, Role, Tenant, tpath, UserRow } from "../api";
import { useAuth, useTenant } from "../App";
import { AgentBadge, Alert, Badge, Empty, Icon, Loading, PageHead, Pager } from "../components";
import { ago, copyText, fmtDate, fmtNum, useAction, useApi, usePoll } from "../util";

// --- agents ------------------------------------------------------------------------------
export function AgentsPage() {
  const { tid, can } = useTenant();
  const [status, setStatus] = useState("active");
  const { data, error, loading, reload } = useApi<AgentInfo[]>(tpath(tid, `/agents?status=${status}`));
  const action = useAction();
  const revoke = (a: AgentInfo) => {
    if (!confirm(`Revoke the agent on ${a.hostname}? It stops reporting until reinstalled with a valid enrollment key.`)) return;
    action.run(async () => { await api.post(tpath(tid, `/agents/${a.id}/revoke`)); reload(); });
  };
  const versions = new Map<string, number>();
  (data ?? []).forEach((a) => versions.set(`${a.version} (${a.build})`, (versions.get(`${a.version} (${a.build})`) ?? 0) + 1));

  return (
    <div className="content">
      <PageHead title="Agents" sub={[...versions].map(([v, n]) => `${n} × ${v}`).join(" · ") || undefined}>
        <div className="chips">
          {["active", "revoked", "uninstalled", ""].map((s) => (
            <button key={s} className={`chip ${status === s ? "on" : ""}`} onClick={() => setStatus(s)}>{s || "all"}</button>
          ))}
        </div>
      </PageHead>
      {(error || action.error) && <Alert>{error || action.error}</Alert>}
      <div className="card flush">
        {loading && !data ? <Loading /> : !data?.length ? <Empty>No agents.</Empty> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Host</th><th>Status</th><th>Version</th><th>Last seen</th><th>Last scan</th><th>Enrolled</th><th /></tr></thead>
              <tbody>
                {data.map((a) => (
                  <tr key={a.id}>
                    <td><Link to={`/t/${tid}/assets/${a.asset_id}`}>{a.hostname}</Link><span className="sub">{a.last_ip}</span></td>
                    <td><AgentBadge online={a.online} status={a.status} />{a.queued_reports > 0 && <span className="sub">{a.queued_reports} queued</span>}</td>
                    <td className="nowrap">{a.version}<span className="sub">{a.build} build</span></td>
                    <td className="nowrap">{ago(a.last_seen_at)}</td>
                    <td className="nowrap">{ago(a.last_scan_at)}<span className="sub">{a.last_scan_status}</span></td>
                    <td className="nowrap">{fmtDate(a.enrolled_at)}</td>
                    <td>{can("company_admin") && a.status === "active" && <button className="btn sm danger" onClick={() => revoke(a)}>Revoke</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// --- enrollment / deployment ------------------------------------------------------------
const KEY_TONE = { active: "good", revoked: "muted", expired: "warning", exhausted: "warning" } as const;

interface DeployInfo {
  server_url: string;
  ca_pinned: boolean;
  builds: AgentBuild[];
  key: EnrollmentKey;
  filename: string;
  script: string;
}

export function EnrollmentPage() {
  const { tid } = useTenant();
  const deploy = useApi<DeployInfo>(tpath(tid, "/deploy"));
  const settings = useApi<Tenant>(tpath(tid));
  const action = useAction();
  const [copied, setCopied] = useState(false);
  const d = deploy.data;
  const setup = d?.builds.find((b) => b.build === "setup");
  const installerName = `vmagent-setup-${(d?.filename ?? "install-vulnmgr-company.ps1").replace(/^install-vulnmgr-|\.ps1$/g, "")}.exe`;

  const copy = async () => {
    if (!d) return;
    setCopied(await copyText(d.script));
    setTimeout(() => setCopied(false), 1500);
  };
  const rotate = () => {
    if (!confirm("Rotate the install-script key? Copies of the current script stop working for new installs. Agents that are already installed keep reporting.")) return;
    action.run(async () => deploy.setData(await api.post<DeployInfo>(tpath(tid, "/deploy/rotate"))));
  };

  return (
    <div className="content">
      <PageHead title="Deploy agents"
                sub="One installer for every Windows host. It detects the Windows version, installs the matching agent and enrolls it in this company; the host appears here within a minute." />
      {(deploy.error || action.error) && <Alert>{deploy.error || action.error}</Alert>}
      <div className="stack">
        <div className="card">
          <div className="panel-title">
            <h2 style={{ margin: 0 }}>Installer</h2>
            <div className="row">
              {d && setup?.available && (
                <a className="btn primary" href={tpath(tid, `/enrollment-keys/${d.key.id}/download?build=setup`)} download>
                  <Icon name="download" />Download {installerName}
                </a>
              )}
              <button className="btn ghost danger" onClick={rotate} disabled={action.busy || !d}>Rotate key</button>
            </div>
          </div>
          {d && !setup?.available && (
            <Alert kind="warn">The installer is not on the server yet: build it with <code>agent\build.ps1</code> and copy <code>dist\*.exe</code> into the agent_builds folder.</Alert>
          )}
          <ul className="ink2" style={{ margin: "4px 0 0", paddingLeft: 20, lineHeight: 1.8 }}>
            <li><strong>Any Windows:</strong> 7 SP1 / Server 2008 R2 up to 11 / Server 2025, 32- or 64-bit. It installs the modern agent on Windows 10+ and the legacy agent on older systems.</li>
            <li><strong>One host:</strong> double-click it and accept the administrator prompt.</li>
            <li><strong>Many hosts:</strong> run it silently as Administrator or SYSTEM (GPO, Intune, SCCM, RMM): <code>{installerName} --quiet</code>. The exit code is 0 on success.</li>
            <li><strong>Again on the same host:</strong> upgrades in place and keeps its identity and history. <strong>Remove:</strong> <code>{installerName} uninstall</code></li>
          </ul>
          {d && (
            <p className="small muted" style={{ marginBottom: 0 }}>
              {fmtNum(d.key.use_count)} host{d.key.use_count === 1 ? "" : "s"} installed · last used {ago(d.key.last_used_at)}
              {d.ca_pinned ? " · agents trust only your private CA" : ""}. The installer and the script below contain this company's
              enrollment key: whoever has them can add hosts here, but cannot read any data. Rotate the key if they leak; installed agents keep working.
            </p>
          )}
        </div>

        <div className="card">
          <div className="panel-title">
            <h2 style={{ margin: 0 }}>Or: PowerShell one-liner</h2>
            <div className="row">
              <button className="btn" onClick={copy} disabled={!d}><Icon name="copy" />{copied ? "Copied" : "Copy one-liner"}</button>
              <a className="btn" href={tpath(tid, "/deploy/script.ps1")} download><Icon name="download" />Download .ps1</a>
            </div>
          </div>
          <p className="small ink2">
            Paste it into an elevated Windows PowerShell: it downloads the same installer from this server and runs it. Windows 7 /
            2008 R2 additionally need the .NET TLS 1.2 update; there, the installer above is simpler. The .ps1 is the same line for GPO,
            Intune or an RMM.
          </p>
          {d ? <pre className="code wrap" aria-label="PowerShell one-liner">{d.script}</pre> : <Loading />}
        </div>

        {settings.data && <AgentSettings tid={tid} t={settings.data} onSaved={settings.reload} />}

        <details className="card">
          <summary>Advanced: separate enrollment keys and direct .exe downloads</summary>
          <ManualKeys tid={tid} onChanged={deploy.reload} />
        </details>
      </div>
    </div>
  );
}

/** Extra keys for special cases: per-site keys, an agent limit or an expiry, or the plain .exe with --key. */
function ManualKeys({ tid, onChanged }: { tid: string; onChanged: () => void }) {
  const keys = useApi<EnrollmentKey[]>(tpath(tid, "/enrollment-keys"));
  const builds = useApi<{ builds: AgentBuild[]; server_url: string; ca_pinned: boolean }>("/api/v1/agent-builds");
  const action = useAction();
  const [created, setCreated] = useState<EnrollmentKey | null>(null);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [form, setForm] = useState({ name: "", expires: "", max: "" });
  const [copied, setCopied] = useState(false);

  const create = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      const k = await api.post<EnrollmentKey>(tpath(tid, "/enrollment-keys"), {
        name: form.name,
        expires_in_days: form.expires ? Number(form.expires) : null,
        max_agents: form.max ? Number(form.max) : null,
      });
      setCreated(k);
      setForm({ name: "", expires: "", max: "" });
      keys.reload();
    });
  };
  const reveal = (k: EnrollmentKey) =>
    action.run(async () => {
      const r = await api.get<{ key: string }>(tpath(tid, `/enrollment-keys/${k.id}/reveal`));
      setRevealed((m) => ({ ...m, [k.id]: r.key }));
    });
  const revoke = (k: EnrollmentKey) => {
    const extra = k.is_default ? " This is the install-script key: a new one is created and the script on this page changes." : "";
    if (!confirm(`Revoke "${k.name}"? New installs with it will fail. Agents already enrolled keep working.${extra}`)) return;
    action.run(async () => { await api.post(tpath(tid, `/enrollment-keys/${k.id}/revoke`)); keys.reload(); if (k.is_default) onChanged(); });
  };
  const copy = async (text: string) => { setCopied(await copyText(text)); setTimeout(() => setCopied(false), 1500); };

  const available = (builds.data?.builds ?? []).filter((b) => b.available);

  return (
    <div className="stack" style={{ marginTop: 14 }}>
      <p className="small ink2" style={{ margin: 0 }}>
        Use a separate key for a site or a customer batch, with an agent limit or an expiry. Each download below has the key built in
        (<code>vmagent-…exe install</code>), or use the plain exe with <code>vmagent.exe install --server {builds.data?.server_url ?? "https://…"} --key &lt;key&gt;</code>.
      </p>
      {action.error && <Alert>{action.error}</Alert>}
        <div>
          <h3>New enrollment key</h3>
          <form className="form-grid" onSubmit={create}>
            <label className="field">Name<input required maxLength={200} placeholder="e.g. Office PCs - Dec 2026" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <label className="field">Expires after (days)<input type="number" min={1} max={3650} placeholder="never" value={form.expires} onChange={(e) => setForm({ ...form, expires: e.target.value })} /></label>
            <label className="field">Max agents<input type="number" min={1} placeholder="unlimited" value={form.max} onChange={(e) => setForm({ ...form, max: e.target.value })} /></label>
            <button className="btn primary" disabled={action.busy}>Create key</button>
          </form>
          {created?.key && (
            <div style={{ marginTop: 14 }}>
              <Alert kind="ok">Key created. It is embedded in every download below; you only need to copy it for the <code>--key</code> install method.</Alert>
              <div className="row" style={{ marginTop: 8 }}>
                <div className="secret" style={{ flex: 1 }}>{created.key}</div>
                <button className="btn" onClick={() => copy(created.key!)}><Icon name="copy" />{copied ? "Copied" : "Copy"}</button>
              </div>
            </div>
          )}
        </div>

        <div>
          <h3>Enrollment keys</h3>
          {keys.loading && !keys.data ? <Loading /> : !keys.data?.length ? <Empty>No keys yet.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Key</th><th>Status</th><th className="num">Agents</th><th>Expires</th><th>Last used</th><th>Download / actions</th></tr></thead>
                <tbody>
                  {keys.data.map((k) => (
                    <tr key={k.id}>
                      <td>
                        <strong>{k.name}</strong>{k.is_default && <> <Badge tone="info">install script</Badge></>}
                        <span className="sub mono">{revealed[k.id] ?? k.key_prefix}</span>
                      </td>
                      <td><Badge tone={KEY_TONE[k.status]}>{k.status}</Badge></td>
                      <td className="num">{k.use_count}{k.max_agents ? ` / ${k.max_agents}` : ""}</td>
                      <td className="nowrap">{k.expires_at ? fmtDate(k.expires_at) : "Never"}</td>
                      <td className="nowrap">{ago(k.last_used_at)}</td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          {k.status !== "revoked" && available.map((b) => (
                            <a key={b.build} className="btn sm" href={tpath(tid, `/enrollment-keys/${k.id}/download?build=${b.build}`)} title={b.description} download>
                              <Icon name="download" size={14} />{b.build}
                            </a>
                          ))}
                          {!revealed[k.id] && <button className="btn sm ghost" onClick={() => reveal(k)}>Reveal</button>}
                          {revealed[k.id] && <button className="btn sm ghost" onClick={() => copy(revealed[k.id])}>{copied ? "Copied" : "Copy"}</button>}
                          {k.status !== "revoked" && <button className="btn sm ghost danger" onClick={() => revoke(k)}>Revoke</button>}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
    </div>
  );
}

function AgentSettings({ tid, t, onSaved }: { tid: string; t: Tenant; onSaved: () => void }) {
  const [hb, setHb] = useState(String(Math.round(t.heartbeat_interval_sec / 60)));
  const [scan, setScan] = useState(String(Math.round(t.scan_interval_sec / 3600)));
  const [online, setOnline] = useState(t.wu_online_scan);
  const action = useAction();
  const [saved, setSaved] = useState(false);
  const save = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await api.patch(tpath(tid), { heartbeat_interval_sec: Number(hb) * 60, scan_interval_sec: Number(scan) * 3600, wu_online_scan: online });
      setSaved(true);
      onSaved();
    });
  };
  return (
    <div className="card">
      <h2>Agent settings</h2>
      <p className="small ink2">Agents pick these up on their next heartbeat.</p>
      {action.error && <Alert>{action.error}</Alert>}
      <form className="form-grid" onSubmit={save}>
        <label className="field">Heartbeat every (minutes)<input type="number" min={1} max={1440} value={hb} onChange={(e) => setHb(e.target.value)} /></label>
        <label className="field">Full scan every (hours)<input type="number" min={1} max={168} value={scan} onChange={(e) => setScan(e.target.value)} /></label>
        <label className="field">
          WSUS hosts: also check Microsoft Update
          <select value={online ? "1" : "0"} onChange={(e) => setOnline(e.target.value === "1")}>
            <option value="1">Yes: show what is really missing</option>
            <option value="0">No: only what WSUS approved</option>
          </select>
        </label>
        <button className="btn primary" disabled={action.busy}>{saved ? "Saved" : "Save"}</button>
      </form>
    </div>
  );
}

// --- users ---------------------------------------------------------------------------------
const ROLE_LABEL: Record<Role, string> = { viewer: "Viewer", analyst: "Analyst", company_admin: "Company admin", platform_admin: "Platform admin" };

export function UsersPage() {
  const { tid } = useTenant();
  const { me } = useAuth();
  const { data, error, loading, reload } = useApi<UserRow[]>(tpath(tid, "/users"));
  const action = useAction();
  const [form, setForm] = useState({ email: "", name: "", role: "analyst", password: "" });

  const create = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await api.post(tpath(tid, "/users"), form);
      setForm({ email: "", name: "", role: "analyst", password: "" });
      reload();
    });
  };
  const patch = (u: UserRow, body: object) => action.run(async () => { await api.patch(tpath(tid, `/users/${u.id}`), body); reload(); });
  const resetPassword = (u: UserRow) => {
    const pw = prompt(`New password for ${u.email} (at least 12 characters). All their sessions end.`);
    if (pw) patch(u, { password: pw });
  };
  const resetMfa = (u: UserRow) => {
    if (confirm(`Remove two-factor authentication from ${u.email}? They can set it up again after signing in.`))
      action.run(async () => { await api.post(tpath(tid, `/users/${u.id}/reset-mfa`)); reload(); });
  };

  return (
    <div className="content">
      <PageHead title="Users" sub="People who can sign in to this company's panel." />
      {(error || action.error) && <Alert>{error || action.error}</Alert>}
      <div className="stack">
        <div className="card">
          <h2>Add user</h2>
          <form className="form-grid" onSubmit={create}>
            <label className="field">Email<input type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></label>
            <label className="field">Name<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <label className="field">Role
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="viewer">Viewer: read only</option>
                <option value="analyst">Analyst: + request scans, edit assets</option>
                <option value="company_admin">Company admin: + keys, users, audit</option>
              </select>
            </label>
            <label className="field">Initial password<input type="password" minLength={12} required autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></label>
            <button className="btn primary" disabled={action.busy}>Add user</button>
          </form>
        </div>
        <div className="card flush">
          {loading && !data ? <Loading /> : !data?.length ? <Empty>No users.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>User</th><th>Role</th><th>Security</th><th>Last sign-in</th><th /></tr></thead>
                <tbody>
                  {data.map((u) => (
                    <tr key={u.id}>
                      <td><strong>{u.name || u.email}</strong><span className="sub">{u.email}</span></td>
                      <td>
                        {u.id === me.id ? ROLE_LABEL[u.role] : (
                          <select value={u.role} onChange={(e) => patch(u, { role: e.target.value })} aria-label={`Role of ${u.email}`}>
                            {(["viewer", "analyst", "company_admin"] as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                          </select>
                        )}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          {u.mfa_enabled ? <Badge tone="good">2FA on</Badge> : <Badge tone="warning">No 2FA</Badge>}
                          {!u.is_active && <Badge>Disabled</Badge>}
                          {u.locked && <Badge tone="serious">Locked</Badge>}
                        </div>
                      </td>
                      <td className="nowrap">{ago(u.last_login_at)}</td>
                      <td>
                        {u.id !== me.id && (
                          <div className="row" style={{ gap: 4 }}>
                            <button className="btn sm ghost" onClick={() => resetPassword(u)}>Reset password</button>
                            {u.mfa_enabled && <button className="btn sm ghost" onClick={() => resetMfa(u)}>Reset 2FA</button>}
                            <button className="btn sm ghost danger" onClick={() => patch(u, { is_active: !u.is_active })}>{u.is_active ? "Disable" : "Enable"}</button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// --- audit log -------------------------------------------------------------------------------
export function AuditPage() {
  const { tid } = useTenant();
  const [offset, setOffset] = useState(0);
  const limit = 100;
  const { data, error, loading } = useApi<Page<AuditRow>>(tpath(tid, `/audit?limit=${limit}&offset=${offset}`));
  return (
    <div className="content">
      <PageHead title="Audit log" sub="Sign-ins, configuration changes, key use and agent enrollment for this company." />
      {error && <Alert>{error}</Alert>}
      <div className="card flush">
        {loading && !data ? <Loading /> : !data?.items.length ? <Empty>No events.</Empty> : (
          <>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th><th>IP</th></tr></thead>
                <tbody>
                  {data.items.map((r) => (
                    <tr key={r.id}>
                      <td className="nowrap">{fmtDate(r.created_at, true)}</td>
                      <td>{r.actor_name || "—"}<span className="sub">{r.actor}</span></td>
                      <td className="mono small nowrap">{r.action}</td>
                      <td className="small">
                        {Object.keys(r.details).length > 0 && (
                          <details><summary>{Object.entries(r.details).slice(0, 2).map(([k, v]) => `${k}: ${typeof v === "object" ? "…" : String(v)}`).join(", ")}</summary>
                            <pre className="json">{JSON.stringify(r.details, null, 2)}</pre>
                          </details>
                        )}
                      </td>
                      <td className="mono small">{r.ip}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager total={data.total} limit={limit} offset={offset} onChange={setOffset} />
          </>
        )}
      </div>
    </div>
  );
}

// --- Microsoft security data (platform admin) -------------------------------------------------
function MsrcCard() {
  const { data, reload } = useApi<MsrcStatus>("/api/v1/msrc/status");
  const action = useAction();
  usePoll(!!data?.running, reload, 5000);
  const syncNow = () => action.run(async () => { await api.post("/api/v1/msrc/sync"); setTimeout(reload, 1000); });
  return (
    <div className="card">
      <div className="panel-title">
        <h2 style={{ margin: 0 }}>Microsoft security data</h2>
        <button className="btn" onClick={syncNow} disabled={action.busy || data?.running}>{data?.running ? "Updating…" : "Sync now"}</button>
      </div>
      <p className="small ink2" style={{ margin: 0 }}>
        The Security Update Guide feed behind the exact-build check: every Windows security fix with the build that contains it.
        It updates automatically every few hours and then re-checks all assets of all companies.
      </p>
      {data && (
        <p className="small" style={{ marginBottom: 0 }}>
          {data.documents ? <>{data.documents} monthly releases (last {data.months} months), {fmtNum(data.fix_rows)} Windows fixes,
            newest {fmtDate(data.latest_release)}, checked {ago(data.last_fetched_at)}.</> : "Not downloaded yet."}
          {!data.enabled && " Automatic updates are off (VM_MSRC_SYNC_ENABLED=false)."}
        </p>
      )}
      {(action.error || data?.last_error) && <div style={{ marginTop: 10 }}><Alert>{action.error || data?.last_error}</Alert></div>}
    </div>
  );
}

// --- companies (platform admin) ------------------------------------------------------------
export function CompaniesPage() {
  const { refresh } = useAuth();
  const { data, error, loading, reload } = useApi<Tenant[]>("/api/v1/tenants");
  const action = useAction();
  const [name, setName] = useState("");

  const create = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await api.post("/api/v1/tenants", { name });
      setName("");
      reload();
      await refresh();
    });
  };
  const toggle = (t: Tenant) => {
    if (t.is_active && !confirm(`Disable ${t.name}? Its users cannot sign in and its agents stop being accepted.`)) return;
    action.run(async () => { await api.patch(`/api/v1/tenants/${t.id}`, { is_active: !t.is_active }); reload(); await refresh(); });
  };

  return (
    <div className="content">
      <PageHead title="Companies" sub="Each company's assets, users and keys are fully isolated." />
      {(error || action.error) && <Alert>{error || action.error}</Alert>}
      <div className="stack">
        <MsrcCard />
        <div className="card">
          <form className="row" onSubmit={create}>
            <input required minLength={2} maxLength={200} placeholder="Company name" value={name} onChange={(e) => setName(e.target.value)} style={{ flex: 1, maxWidth: 360 }} />
            <button className="btn primary" disabled={action.busy}>Add company</button>
          </form>
        </div>
        <div className="card flush">
          {loading && !data ? <Loading /> : !data?.length ? <Empty>No companies yet.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Company</th><th className="num">Assets</th><th>Created</th><th>Status</th><th /></tr></thead>
                <tbody>
                  {data.map((t) => (
                    <tr key={t.id}>
                      <td><Link to={`/t/${t.id}/dashboard`}><strong>{t.name}</strong></Link></td>
                      <td className="num">{fmtNum(t.asset_count)}</td>
                      <td className="nowrap">{fmtDate(t.created_at)}</td>
                      <td>{t.is_active ? <Badge tone="good">Active</Badge> : <Badge>Disabled</Badge>}</td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          <Link className="btn sm" to={`/t/${t.id}/enrollment`}>Deploy</Link>
                          <Link className="btn sm" to={`/t/${t.id}/users`}>Users</Link>
                          <button className="btn sm ghost danger" onClick={() => toggle(t)}>{t.is_active ? "Disable" : "Enable"}</button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
