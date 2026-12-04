import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { AssetSummary, Page, tpath } from "../api";
import { useTenant } from "../App";
import { AgentBadge, Alert, Badge, BuildBadge, Empty, Loading, PageHead, Pager, ScanBadge } from "../components";
import { ago, CRITICALITY, firstScanRunning, useApi, usePoll } from "../util";

const FILTERS: [string, string][] = [
  ["", "All"],
  ["missing", "Missing updates"],
  ["critical", "Critical"],
  ["behind", "Build behind"],
  ["exploited", "Exploited CVEs"],
  ["eol", "End of support"],
  ["reboot", "Reboot pending"],
  ["wu_error", "Check failing"],
  ["stale", "Stale agent"],
  ["compliant", "Compliant"],
];
const LIMIT = 50;

export default function Assets() {
  const { tid } = useTenant();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const filter = params.get("filter") ?? "";
  const sort = params.get("sort") ?? "-missing";
  const offset = Number(params.get("offset") ?? 0);
  const [q, setQ] = useState(params.get("q") ?? "");

  // Debounce the search box into the URL.
  useEffect(() => {
    const t = setTimeout(() => {
      if ((params.get("q") ?? "") !== q) update({ q, offset: "" });
    }, 300);
    return () => clearTimeout(t);
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps

  const update = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  const qs = new URLSearchParams({ q: params.get("q") ?? "", filter, sort, limit: String(LIMIT), offset: String(offset) });
  const { data, error, loading, reload } = useApi<Page<AssetSummary>>(tpath(tid, `/assets?${qs}`));
  // Newly deployed hosts: refresh until their first scan has arrived.
  usePoll(!!data?.items.some(firstScanRunning), reload, 15000);

  return (
    <div className="content">
      <PageHead title="Assets" sub={data ? `${data.total} matching` : undefined}>
        <input type="search" placeholder="Search hostname or OS" value={q} onChange={(e) => setQ(e.target.value)}
               aria-label="Search assets" style={{ width: 240 }} />
        <select value={sort} onChange={(e) => update({ sort: e.target.value, offset: "" })} aria-label="Sort">
          <option value="-missing">Most exposed first</option>
          <option value="hostname">Hostname</option>
          <option value="os">Operating system</option>
          <option value="-last_inventory">Recently scanned</option>
          <option value="-criticality">Criticality</option>
        </select>
      </PageHead>
      <div className="chips" style={{ marginBottom: 14 }}>
        {FILTERS.map(([id, label]) => (
          <button key={id} className={`chip ${filter === id ? "on" : ""}`} onClick={() => update({ filter: id, offset: "" })}>
            {label}
          </button>
        ))}
      </div>
      {error && <Alert>{error}</Alert>}
      <div className="card flush">
        {loading && !data ? (
          <Loading />
        ) : !data || data.items.length === 0 ? (
          <Empty>No assets match.</Empty>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Operating system</th>
                    <th className="num">Missing</th>
                    <th>Status</th>
                    <th>Last inventory</th>
                    <th>Agent</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((a) => (
                    <tr key={a.id} className="clickable" onClick={() => navigate(`/t/${tid}/assets/${a.id}`)}>
                      <td>
                        <Link to={`/t/${tid}/assets/${a.id}`} onClick={(e) => e.stopPropagation()}><strong>{a.hostname}</strong></Link>
                        <span className="sub">
                          {a.ip_addresses.slice(0, 2).join(", ") || a.fqdn}
                          {a.criticality >= 3 && ` · ${CRITICALITY[a.criticality]} criticality`}
                        </span>
                      </td>
                      <td>
                        {a.os_name || "—"}
                        <span className="sub mono">{a.os_version}</span>
                      </td>
                      <td className="num">
                        <strong>{a.missing_required}</strong>
                        {a.missing_critical > 0 && <span className="sub">{a.missing_critical} critical</span>}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          {a.is_eol && <Badge tone="critical">End of support</Badge>}
                          {a.msrc_status === "behind" && <BuildBadge status="behind" latestKb={a.msrc_latest_kb} updatesBehind={a.msrc_updates_behind} />}
                          {a.msrc_exploited > 0 && <Badge tone="critical">{a.msrc_exploited} exploited CVE{a.msrc_exploited > 1 ? "s" : ""}</Badge>}
                          {a.reboot_pending && <Badge tone="warning">Reboot pending</Badge>}
                          {a.wu_last_scan_status !== "ok" && <ScanBadge status={a.wu_last_scan_status} firstScanRunning={firstScanRunning(a)} />}
                          {!a.is_eol && !a.reboot_pending && a.wu_last_scan_status === "ok" && a.missing_required === 0 && a.msrc_status !== "behind" && (
                            <Badge tone="good">Compliant</Badge>
                          )}
                        </div>
                      </td>
                      <td className="nowrap">{ago(a.last_inventory_at)}</td>
                      <td>
                        {a.agent ? <AgentBadge online={a.agent.online} status={a.agent.status} /> : <Badge>None</Badge>}
                        {a.agent && <span className="sub">seen {ago(a.agent.last_seen_at)}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => update({ offset: o ? String(o) : "" })} />
          </>
        )}
      </div>
    </div>
  );
}
