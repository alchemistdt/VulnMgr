import { Link } from "react-router";
import { MsrcStatus, Summary, tpath } from "../api";
import { useTenant } from "../App";
import { Alert, Badge, BarList, Empty, Icon, Loading, PageHead, SeverityBadge, Tile } from "../components";
import { ago, fmtDate, fmtNum, useApi } from "../util";

export default function Dashboard() {
  const { tid, tenant } = useTenant();
  const { data: s, error, loading } = useApi<Summary>(tpath(tid, "/summary"));
  const { data: ms } = useApi<MsrcStatus>("/api/v1/msrc/status");
  const base = `/t/${tid}`;

  if (loading && !s) return <div className="content"><Loading /></div>;
  if (error || !s) return <div className="content"><Alert>{error}</Alert></div>;

  const compliance = s.assets_total ? Math.round((s.assets_compliant / s.assets_total) * 100) : 0;
  const open = s.open_findings;
  const openTotal = Object.values(open).reduce((a, b) => a + b, 0);

  return (
    <div className="content">
      <PageHead title="Dashboard" sub={tenant?.name} />

      {s.assets_total === 0 ? (
        <div className="card">
          <h2>No assets yet</h2>
          <p className="ink2">
            Deploy the agent to start collecting patch and software data.{" "}
            <Link to={`${base}/enrollment`}>Create an enrollment key and download the agent</Link>.
          </p>
        </div>
      ) : (
        <div className="stack">
          <div className="card hero">
            <div>
              <div className="figure">{compliance}%</div>
              <div className="meter" aria-hidden="true"><span style={{ width: `${compliance}%` }} /></div>
            </div>
            <div className="caption">
              <strong>{fmtNum(s.assets_compliant)} of {fmtNum(s.assets_total)} assets are compliant</strong>: no missing
              security or critical updates, a supported OS, a successful Windows Update check, and a build that contains
              every security fix Microsoft has published for it.
            </div>
          </div>

          <div className="grid tiles">
            <Tile label="Missing security updates" icon="updates" tone="serious" value={s.assets_missing_required}
                  hint="assets" to={`${base}/assets?filter=missing`} />
            <Tile label="Missing critical-rated updates" icon="alert" tone="critical" value={s.assets_missing_critical}
                  hint="assets (MSRC Critical)" to={`${base}/assets?filter=critical`} />
            <Tile label="Build behind Microsoft's latest" icon="updates" tone="serious" value={s.assets_behind_build}
                  hint={s.assets_build_unexplained ? `${s.assets_build_unexplained} not reported by Windows Update` : "exact-build check"}
                  to={`${base}/assets?filter=behind`} />
            <Tile label="Exploited CVEs open" icon="alert" tone="critical" value={s.assets_exploited_cves}
                  hint="assets with known-exploited CVEs" to={`${base}/assets?filter=exploited`} />
            <Tile label="End of support OS" icon="skull" tone="critical" value={s.assets_eol}
                  hint="no patches from Microsoft" to={`${base}/assets?filter=eol`} />
            <Tile label="Reboot pending" icon="reboot" tone="warning" value={s.assets_reboot_pending}
                  hint="patch installed, not active" to={`${base}/assets?filter=reboot`} />
            <Tile label="Update check failing" icon="x" tone="serious" value={s.assets_wu_failing}
                  hint="cannot confirm patch level" to={`${base}/assets?filter=wu_error`} />
            <Tile label="Stale agents" icon="wifi_off" tone="warning" value={s.assets_stale}
                  hint={`no check-in for ${s.stale_after_days}+ days`} to={`${base}/assets?filter=stale`} />
          </div>

          <div className="grid two">
            <div className="card flush">
              <div className="card-head">
                <h2>Most widespread missing updates</h2>
                <Link to={`${base}/updates`} className="small">All updates</Link>
              </div>
              {s.top_missing_updates.length === 0 ? (
                <Empty>No required updates are missing. <Icon name="check" /></Empty>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Update</th><th>Severity</th><th className="num">Assets</th></tr></thead>
                    <tbody>
                      {s.top_missing_updates.map((u) => (
                        <tr key={u.kb + u.title}>
                          <td className="wrap">
                            <span className="mono">{u.kb || "—"}</span>
                            <span className="sub">{u.title}</span>
                          </td>
                          <td><SeverityBadge severity={u.severity} /></td>
                          <td className="num">{fmtNum(u.hosts)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="stack">
              <div className="card">
                <h2>Open findings</h2>
                <div className="row" style={{ gap: 16 }}>
                  <div><div className="tile"><div className="value">{fmtNum(openTotal)}</div></div><span className="muted small">open</span></div>
                  <div className="stack" style={{ gap: 6 }}>
                    {(["critical", "important", "moderate", "low", "unspecified"] as const)
                      .filter((k) => open[k])
                      .map((k) => (
                        <div key={k} className="row"><SeverityBadge severity={k} /><span className="num">{fmtNum(open[k])}</span></div>
                      ))}
                  </div>
                </div>
                <p className="small ink2" style={{ marginBottom: 0 }}>
                  Fixed in the last 30 days: <strong>{fmtNum(s.fixed_last_30d)}</strong>
                  {s.mttr_days_90d !== null && <> · Mean time to remediate (90 days): <strong>{s.mttr_days_90d} days</strong></>}
                  {s.oldest_open_finding_at && <> · Oldest open: {ago(s.oldest_open_finding_at)}</>}
                </p>
              </div>
              <div className="card">
                <h2>Operating systems</h2>
                <BarList
                  unit="assets"
                  rows={s.os_breakdown.map((o) => ({
                    label: o.os_name,
                    text: o.os_name + (o.is_eol ? " (end of support)" : ""),
                    value: o.count,
                    extra: o.is_eol ? <Badge tone="critical">EOL</Badge> : undefined,
                  }))}
                />
              </div>
            </div>
          </div>
          {ms && (
            <p className="small muted" style={{ margin: 0 }}>
              Microsoft security data: {ms.documents ? <>{ms.documents} releases up to {fmtDate(ms.latest_release)}, checked {ago(ms.last_fetched_at)}</> : "not downloaded yet"}
              {ms.running && " · updating now…"}
              {ms.last_error && <> · <span style={{ color: "var(--critical-ink)" }}>last update failed: {ms.last_error}</span></>}
            </p>
          )}
          {s.assets_never_scanned > 0 && (
            <Alert kind="warn">
              {s.assets_never_scanned} newly deployed asset(s) are running their first scan; it starts right after install
              and their results appear within a few minutes.
            </Alert>
          )}
        </div>
      )}
    </div>
  );
}
