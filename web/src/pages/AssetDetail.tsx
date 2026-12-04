import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, AssetDetail, CveRow, Finding, InstalledUpdate, MissingUpdate, ReportRow, SoftwareRow, tpath } from "../api";
import { useTenant } from "../App";
import {
  AgentBadge, Alert, Badge, BUILD_REASON_LABEL, BuildBadge, Empty, Loading, PageHead, ScanBadge, SeverityBadge, Tabs,
} from "../components";
import { ago, CRITICALITY, firstScanRunning, fmtBytes, fmtDate, useAction, useApi, usePoll } from "../util";

type TabId = "overview" | "vulns" | "missing" | "installed" | "software" | "findings" | "agent";

export default function AssetDetailPage() {
  const { tid, can } = useTenant();
  const { assetId } = useParams();
  const navigate = useNavigate();
  const base = tpath(tid, `/assets/${assetId}`);
  const { data: a, error, loading, reload } = useApi<AssetDetail>(base);
  const [tab, setTab] = useState<TabId>("overview");
  const action = useAction();
  const [notice, setNotice] = useState<string | null>(null);
  const firstScan = !!a && firstScanRunning(a);
  usePoll(firstScan, reload, 10000);

  if (loading && !a) return <div className="content"><Loading /></div>;
  if (error || !a) return <div className="content"><Alert>{error ?? "Not found"}</Alert></div>;
  const agent = a.agents.find((x) => x.status === "active") ?? a.agents[0];

  const scanNow = () =>
    action.run(async () => {
      const r = await api.post<{ message: string }>(`${base}/scan`);
      setNotice(r.message);
      reload();
    });
  const remove = () => {
    if (!confirm(`Delete ${a.hostname}? Its agent credential is removed too; the agent must be reinstalled to report again.`)) return;
    action.run(async () => {
      await api.del(base);
      navigate(`/t/${tid}/assets`);
    });
  };
  const setCriticality = (c: number) => action.run(async () => { await api.patch(base, { criticality: c }); reload(); });

  return (
    <div className="content">
      <div className="small" style={{ marginBottom: 8 }}><Link to={`/t/${tid}/assets`}>← Assets</Link></div>
      <PageHead
        title={a.hostname}
        sub={<>{a.os_name || "Unknown OS"} · <span className="mono">{a.os_version}</span>{a.fqdn && a.fqdn !== a.hostname.toLowerCase() && <> · {a.fqdn}</>}</>}
      >
        {can("analyst") && agent?.status === "active" && (
          <button className="btn" onClick={scanNow} disabled={action.busy || agent.scan_requested}>
            {agent.scan_requested ? "Scan requested" : "Scan now"}
          </button>
        )}
        {can("company_admin") && <button className="btn danger" onClick={remove} disabled={action.busy}>Delete</button>}
      </PageHead>

      <div className="row" style={{ marginBottom: 16, gap: 6 }}>
        {a.is_eol && <Badge tone="critical">End of support since {fmtDate(a.eol_date)}</Badge>}
        {a.reboot_pending && <Badge tone="warning">Reboot pending</Badge>}
        <ScanBadge status={a.wu_last_scan_status} firstScanRunning={firstScan} />
        <BuildBadge status={a.msrc_status} latestKb={a.msrc_latest_kb} updatesBehind={a.msrc_updates_behind} />
        {agent ? <AgentBadge online={agent.online} status={agent.status} /> : <Badge>No agent</Badge>}
        <Badge tone="info">{a.missing_required} required update{a.missing_required === 1 ? "" : "s"} missing</Badge>
      </div>
      {notice && <Alert kind="ok">{notice}</Alert>}
      {firstScan && (
        <div style={{ margin: "12px 0" }}>
          <Alert kind="info">
            <strong>First scan running.</strong> The agent started scanning right after it was installed. The Windows Update check usually
            takes 1–5 minutes (longer on Windows 7 / Server 2008 R2). This page updates by itself.
          </Alert>
        </div>
      )}
      {action.error && <Alert>{action.error}</Alert>}
      {a.is_eol && (
        <div style={{ margin: "12px 0" }}>
          <Alert kind="error">
            <strong>{a.os_product || a.os_name} is out of support.</strong> Microsoft no longer publishes security
            updates for it, so "0 missing updates" does not mean this host is patched. {a.eol_note}
          </Alert>
        </div>
      )}

      <Tabs<TabId>
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "vulns", label: "Vulnerabilities", count: a.msrc_open_cves },
          { id: "missing", label: "Missing updates", count: a.missing_total },
          { id: "installed", label: "Installed updates" },
          { id: "software", label: "Software", count: a.software_count },
          { id: "findings", label: "Findings" },
          { id: "agent", label: "Agent" },
        ]}
      />
      {tab === "overview" && <Overview a={a} canEdit={can("analyst")} onCriticality={setCriticality} />}
      {tab === "vulns" && <VulnsTab path={`${base}/cves`} check={a.msrc} />}
      {tab === "missing" && <MissingTab path={`${base}/missing-updates`} />}
      {tab === "installed" && <InstalledTab path={`${base}/installed-updates`} />}
      {tab === "software" && <SoftwareTab path={`${base}/software`} />}
      {tab === "findings" && <FindingsTab path={`${base}/findings`} />}
      {tab === "agent" && <AgentTab a={a} path={`${base}/reports`} />}
    </div>
  );
}

function Fact({ k, v }: { k: string; v: React.ReactNode }) {
  return (<div><dt>{k}</dt><dd>{v === "" || v === null || v === undefined ? "—" : v}</dd></div>);
}

function Overview({ a, canEdit, onCriticality }: { a: AssetDetail; canEdit: boolean; onCriticality: (c: number) => void }) {
  const wu = a.wu_config as Record<string, string | number | boolean>;
  return (
    <div className="stack">
      <BuildCheckCard a={a} />
      <div className="card">
        <h2>System</h2>
        <dl className="facts">
          <Fact k="Operating system" v={a.os_caption || a.os_name} />
          <Fact k="Version / build" v={<span className="mono">{a.os_display_version} {a.os_version}</span>} />
          <Fact k="Edition" v={a.os_edition} />
          <Fact k="Architecture" v={a.os_arch} />
          <Fact k="Installation type" v={a.os_install_type} />
          <Fact k="Installed" v={fmtDate(a.os_install_date)} />
          <Fact k="Support ends" v={a.eol_date ? fmtDate(a.eol_date) : "Unknown"} />
          <Fact k="Last boot" v={a.last_boot_at ? `${fmtDate(a.last_boot_at, true)} (${ago(a.last_boot_at)})` : "—"} />
          <Fact k="Domain" v={a.part_of_domain ? a.domain : `Workgroup${a.domain ? ` (${a.domain})` : ""}`} />
          <Fact k="Hardware" v={[a.manufacturer, a.model].filter(Boolean).join(" ")} />
          <Fact k="Serial" v={<span className="mono">{a.serial}</span>} />
          <Fact k="First seen" v={fmtDate(a.first_seen_at)} />
          <Fact
            k="Criticality"
            v={canEdit ? (
              <select value={a.criticality} onChange={(e) => onCriticality(Number(e.target.value))} aria-label="Criticality">
                {[1, 2, 3, 4].map((c) => <option key={c} value={c}>{CRITICALITY[c]}</option>)}
              </select>
            ) : CRITICALITY[a.criticality]}
          />
        </dl>
      </div>
      <div className="split">
        <div className="card">
          <h2>Windows Update</h2>
          <dl className="facts">
            <Fact k="Source" v={a.wu_source === "wsus" ? `WSUS (${a.wu_server})` : "Windows Update / Microsoft Update"} />
            <Fact k="Last check" v={ago(a.wu_last_scan_at)} />
            <Fact k="Last successful check" v={ago(a.wu_last_success_at)} />
            <Fact k="Service start" v={String(wu.service_start_type ?? "")} />
            <Fact k="Automatic updates" v={wu.no_auto_update ? "Disabled by policy" : "Allowed"} />
            <Fact k="Quality update deferral" v={wu.defer_quality_days ? `${wu.defer_quality_days} days` : "None"} />
            {wu.target_group ? <Fact k="WSUS target group" v={String(wu.target_group)} /> : null}
            {wu.do_not_connect_to_wu_internet ? <Fact k="Internet WU" v="Blocked by policy" /> : null}
          </dl>
          {a.wu_last_error && <div style={{ marginTop: 12 }}><Alert kind="warn"><span className="mono">{a.wu_last_error}</span></Alert></div>}
          {a.reboot_reasons.length > 0 && (
            <p className="small ink2">Reboot signals: {a.reboot_reasons.join(", ")}{!a.reboot_pending && " (file rename only, not counted as a patch reboot)"}</p>
          )}
        </div>
        <div className="card">
          <h2>Network</h2>
          {a.interfaces.length === 0 ? <p className="muted">No interfaces reported.</p> : (
            <table>
              <tbody>
                {a.interfaces.map((n) => (
                  <tr key={n.name + n.mac}>
                    <td>{n.name}<span className="sub mono">{n.mac}</span></td>
                    <td className="mono small">{n.ips.join("\n")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

function BuildCheckCard({ a }: { a: AssetDetail }) {
  const c = a.msrc ?? {};
  if (!c.status) return null;
  return (
    <div className="card">
      <div className="panel-title">
        <h2 style={{ margin: 0 }}>Exact-build check (Microsoft data)</h2>
        <BuildBadge status={c.status} latestKb={c.latest_kb} updatesBehind={c.updates_behind} />
      </div>
      <p className="small ink2" style={{ marginTop: 0 }}>
        Compares this host's exact build with every security fix Microsoft has published for its Windows version,
        independently of what the host's update source offers.
      </p>
      {c.note && <Alert kind="info">{c.note}</Alert>}
      {c.status === "behind" && c.reason && (
        <div style={{ marginBottom: 12 }}>
          <Alert kind={c.reason === "consistent" ? "info" : "warn"}>
            <strong>{BUILD_REASON_LABEL[c.reason] ?? c.reason}.</strong> {c.reason_text}
          </Alert>
        </div>
      )}
      {c.host_version && (
        <dl className="facts">
          <Fact k="This host's build" v={<span className="mono">{c.host_version}</span>} />
          <Fact k="Microsoft product" v={(c.products ?? []).join(", ")} />
          <Fact k="Host is on" v={c.level_kb ? <>{c.level_kb}{c.hotpatch ? " (hotpatch)" : ""} · {fmtDate(c.level_release)}</> : "older than the downloaded data"} />
          <Fact k="Latest security update" v={c.latest_kb ? <>{c.latest_kb} · <span className="mono">{c.latest_build}</span> · {fmtDate(c.latest_release)}</> : ""} />
          {c.status === "behind" && (
            <>
              <Fact k="Updates behind" v={c.updates_behind} />
              <Fact k="Open CVEs" v={<>{c.open_cves} ({c.critical_cves} critical{c.exploited_cves ? `, ${c.exploited_cves} exploited` : ""})</>} />
              <Fact k="Highest CVSS" v={c.max_cvss ?? "—"} />
            </>
          )}
        </dl>
      )}
      {c.status === "behind" && (c.missing_kbs ?? []).length > 0 && (
        <div className="table-wrap" style={{ marginTop: 14 }}>
          <table>
            <thead><tr><th>Missing update</th><th>Build it brings</th><th>Released</th><th className="num">CVEs fixed</th></tr></thead>
            <tbody>
              {(c.missing_kbs ?? []).map((k) => (
                <tr key={k.kb}>
                  <td className="mono">{k.kb}</td>
                  <td className="mono">{k.fixed_build}</td>
                  <td className="nowrap">{fmtDate(k.release_date)}</td>
                  <td className="num">{k.cves}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function VulnsTab({ path, check }: { path: string; check: AssetDetail["msrc"] }) {
  const { data, error, loading } = useApi<{ status: string; host_version: string; items: CveRow[] }>(path);
  const [q, setQ] = useState("");
  if (loading && !data) return <Loading />;
  if (error) return <Alert>{error}</Alert>;
  const rows = (data?.items ?? []).filter((r) => !q || (r.cve + " " + r.title).toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="card flush">
      <div className="card-head">
        <input type="search" placeholder="Filter CVEs" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter CVEs" />
        <span className="small muted">
          Fixed by Microsoft in builds newer than <span className="mono">{data?.host_version || check?.host_version || "this build"}</span>
        </span>
      </div>
      {!data?.items.length ? (
        <Empty>{check?.status === "current" ? "This build contains every published Windows security fix." : check?.note || "No open CVEs."}</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>CVE</th><th>Severity</th><th className="num">CVSS</th><th>Fixed by</th><th>Released</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.cve}>
                  <td className="wrap">
                    <a className="mono" href={`https://msrc.microsoft.com/update-guide/vulnerability/${encodeURIComponent(r.cve)}`}
                       target="_blank" rel="noreferrer noopener">{r.cve}</a>
                    {r.exploited && <> <Badge tone="critical">Exploited</Badge></>}
                    {r.publicly_disclosed && <> <Badge tone="warning">Publicly disclosed</Badge></>}
                    <span className="sub">{r.title}</span>
                  </td>
                  <td><SeverityBadge severity={r.severity} /></td>
                  <td className="num">{r.cvss ?? "—"}</td>
                  <td className="mono nowrap">{r.kb}<span className="sub">{r.fixed_build}</span></td>
                  <td className="nowrap">{fmtDate(r.release_date)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function MissingTab({ path }: { path: string }) {
  const { data, error, loading } = useApi<MissingUpdate[]>(path);
  const [all, setAll] = useState(false);
  if (loading && !data) return <Loading />;
  if (error) return <Alert>{error}</Alert>;
  const rows = (data ?? []).filter((u) => all || u.is_required);
  const hidden = (data ?? []).length - (data ?? []).filter((u) => u.is_required).length;
  return (
    <div className="card flush">
      <div className="card-head">
        <span className="ink2 small">Required = security and critical updates. Definitions, drivers and optional previews are listed but do not count.</span>
        <label className="row small"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} style={{ height: 14 }} /> Show all ({hidden} not required)</label>
      </div>
      {rows.length === 0 ? <Empty>No {all ? "" : "required "}updates missing at the last successful check.</Empty> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Update</th><th>Classification</th><th>Severity</th><th>Released</th><th>Missing since</th><th>Seen by</th></tr></thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.id}>
                  <td className="wrap">
                    <span className="mono">{u.kb || "—"}</span>
                    <span className="sub">{u.title}</span>
                    {u.cves.length > 0 && <span className="sub mono">{u.cves.slice(0, 4).join(", ")}{u.cves.length > 4 && ` +${u.cves.length - 4}`}</span>}
                  </td>
                  <td>
                    {u.classification || "—"}
                    {!u.is_required && <span className="sub">not required</span>}
                    {u.is_hidden && <span className="sub"><Badge tone="warning" title="An administrator hid this update on the host; it is still missing">Hidden on host</Badge></span>}
                  </td>
                  <td><SeverityBadge severity={u.msrc_severity} /></td>
                  <td className="nowrap">{fmtDate(u.released_at)}</td>
                  <td className="nowrap">{ago(u.first_seen_at)}</td>
                  <td className="small">{u.sources.map((s) => (s === "default" ? "configured source" : s.replace("_", " "))).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function InstalledTab({ path }: { path: string }) {
  const { data, error, loading } = useApi<InstalledUpdate[]>(path);
  if (loading && !data) return <Loading />;
  if (error) return <Alert>{error}</Alert>;
  return (
    <div className="card flush">
      {!data?.length ? <Empty>No installed updates reported.</Empty> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>KB</th><th>Title</th><th>Installed</th><th>Source</th></tr></thead>
            <tbody>
              {data.map((u, i) => (
                <tr key={i}>
                  <td className="mono nowrap">{u.kb || "—"}</td>
                  <td className="wrap">{u.title}{u.description && <span className="sub">{u.description}</span>}</td>
                  <td className="nowrap">{fmtDate(u.installed_at)}</td>
                  <td className="small">{u.source === "qfe" ? "Hotfix list" : "Update history"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function SoftwareTab({ path }: { path: string }) {
  const [q, setQ] = useState("");
  const { data, error, loading } = useApi<SoftwareRow[]>(path);
  if (loading && !data) return <Loading />;
  if (error) return <Alert>{error}</Alert>;
  const rows = (data ?? []).filter((s) => !q || s.name.toLowerCase().includes(q.toLowerCase()) || s.publisher.toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="card flush">
      <div className="card-head">
        <input type="search" placeholder="Filter software" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter software" />
        <span className="small muted">Version comparison against the latest releases arrives in phase 2.</span>
      </div>
      {rows.length === 0 ? <Empty>No software matches.</Empty> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Scope</th><th>Source</th></tr></thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <td className="wrap">{s.name}{s.install_location && <span className="sub mono">{s.install_location}</span>}</td>
                  <td className="mono nowrap">{s.version || "—"}</td>
                  <td className="small">{s.publisher}</td>
                  <td className="small">{s.scope === "user" ? `User: ${s.user_name || "unknown"}` : "Machine"}{s.arch && <span className="sub">{s.arch}</span>}</td>
                  <td className="small">{{ registry: "Installed programs", appx: "Store / MSIX", office_c2r: "Office Click-to-Run" }[s.source] ?? s.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function FindingsTab({ path }: { path: string }) {
  const [status, setStatus] = useState("open");
  const { data, error, loading } = useApi<Finding[]>(`${path}?status=${status}`);
  return (
    <div className="card flush">
      <div className="card-head">
        <div className="chips">
          {["open", "fixed", ""].map((s) => (
            <button key={s} className={`chip ${status === s ? "on" : ""}`} onClick={() => setStatus(s)}>{s || "all"}</button>
          ))}
        </div>
      </div>
      {error && <Alert>{error}</Alert>}
      {loading && !data ? <Loading /> : !data?.length ? <Empty>No findings.</Empty> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Finding</th><th>Severity</th><th>Status</th><th>First seen</th><th className="num">Age (days)</th></tr></thead>
            <tbody>
              {data.map((f) => (
                <tr key={f.id}>
                  <td className="wrap"><span className="mono">{String(f.details.kb || f.key)}</span><span className="sub">{f.title}</span></td>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td>
                    {f.status === "open" ? <Badge tone="serious">Open</Badge> : f.status === "fixed" ? <Badge tone="good">Fixed {fmtDate(f.fixed_at)}</Badge> : <Badge>Risk accepted</Badge>}
                    {f.reopened_count > 0 && <span className="sub">reopened {f.reopened_count}×</span>}
                  </td>
                  <td className="nowrap">{fmtDate(f.first_seen_at)}</td>
                  <td className="num">{f.age_days}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AgentTab({ a, path }: { a: AssetDetail; path: string }) {
  const { data } = useApi<ReportRow[]>(path);
  return (
    <div className="stack">
      <div className="card flush">
        <div className="card-head"><h2>Agents</h2></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Agent</th><th>Status</th><th>Version</th><th>Last seen</th><th>Last scan</th><th>Enrolled</th></tr></thead>
            <tbody>
              {a.agents.map((g) => (
                <tr key={g.id}>
                  <td className="mono small">{g.id}<span className="sub">{g.last_ip}</span></td>
                  <td><AgentBadge online={g.online} status={g.status} /></td>
                  <td className="nowrap">{g.version} <span className="sub">{g.build} build</span></td>
                  <td className="nowrap">{ago(g.last_seen_at)}</td>
                  <td className="nowrap">{ago(g.last_scan_at)}<span className="sub">{g.last_scan_status}</span></td>
                  <td className="nowrap">{fmtDate(g.enrolled_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="card flush">
        <div className="card-head"><h2>Inventory reports</h2><span className="small muted">last 10 kept</span></div>
        {!data?.length ? <Empty>No reports yet.</Empty> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Received</th><th>Collected</th><th>Result</th><th className="num">Size</th><th className="num">Scan time</th></tr></thead>
              <tbody>
                {data.map((r) => (
                  <tr key={r.id}>
                    <td className="nowrap">{fmtDate(r.received_at, true)}</td>
                    <td className="nowrap">{fmtDate(r.collected_at, true)}</td>
                    <td>
                      {r.status === "processed" ? <ScanBadge status={r.wu_status} /> : r.status === "superseded" ? <Badge>Superseded (older)</Badge> : <Badge tone="critical">Failed</Badge>}
                      {r.error && <span className="sub mono">{r.error}</span>}
                    </td>
                    <td className="num">{fmtBytes(r.size_compressed)}<span className="sub">{fmtBytes(r.size_raw)} raw</span></td>
                    <td className="num">{(r.scan_duration_ms / 1000).toFixed(1)} s</td>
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
