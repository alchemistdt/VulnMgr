import { useState } from "react";
import { Link } from "react-router";
import { FleetUpdate, tpath } from "../api";
import { useTenant } from "../App";
import { Alert, Badge, BarList, Empty, Loading, PageHead, SeverityBadge } from "../components";
import { ago, fmtDate, fmtNum, useApi } from "../util";

interface HostRow { id: string; hostname: string; os_name: string; os_version: string; reboot_pending: boolean; missing_since: string | null }

export function UpdatesPage() {
  const { tid } = useTenant();
  const [requiredOnly, setRequiredOnly] = useState(true);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<FleetUpdate | null>(null);
  const { data, error, loading } = useApi<FleetUpdate[]>(tpath(tid, `/updates?required_only=${requiredOnly}&q=${encodeURIComponent(q)}`));
  const hostsPath = open ? tpath(tid, `/updates/assets?${open.kb ? `kb=${encodeURIComponent(open.kb)}` : `title=${encodeURIComponent(open.title)}`}`) : null;
  const hosts = useApi<HostRow[]>(hostsPath);

  return (
    <div className="content">
      <PageHead title="Missing updates" sub="Every update missing somewhere in this company, most severe and widespread first.">
        <input type="search" placeholder="KB or title" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search updates" />
        <label className="row small"><input type="checkbox" checked={requiredOnly} onChange={(e) => setRequiredOnly(e.target.checked)} style={{ height: 14 }} /> Required only</label>
      </PageHead>
      {error && <Alert>{error}</Alert>}
      <div className={open ? "split" : ""}>
        <div className="card flush">
          {loading && !data ? <Loading /> : !data?.length ? <Empty>Nothing missing.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Update</th><th>Severity</th><th className="num">Assets</th><th>Released</th></tr></thead>
                <tbody>
                  {data.map((u) => (
                    <tr key={u.kb + u.title} className="clickable" onClick={() => setOpen(u)} aria-selected={open === u}>
                      <td className="wrap">
                        <span className="mono">{u.kb || "—"}</span>
                        <span className="sub">{u.title}</span>
                        {!u.is_required && <span className="sub">{u.classification} · not required</span>}
                      </td>
                      <td><SeverityBadge severity={u.severity} /></td>
                      <td className="num"><strong>{fmtNum(u.hosts)}</strong></td>
                      <td className="nowrap">{fmtDate(u.released_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        {open && (
          <div className="card">
            <div className="panel-title">
              <h2 style={{ margin: 0 }}>{open.kb || "Update"} is missing on</h2>
              <button className="btn sm ghost" onClick={() => setOpen(null)}>Close</button>
            </div>
            <p className="small ink2">{open.title}</p>
            {hosts.loading && !hosts.data ? <Loading /> : (
              <table>
                <tbody>
                  {(hosts.data ?? []).map((h) => (
                    <tr key={h.id}>
                      <td><Link to={`/t/${tid}/assets/${h.id}`}>{h.hostname}</Link><span className="sub">{h.os_name}</span></td>
                      <td className="small nowrap">missing {ago(h.missing_since)}{h.reboot_pending && <span className="sub"><Badge tone="warning">Reboot pending</Badge></span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

interface SwAgg { name: string; publisher: string; hosts: number; versions: number }
interface SwVersions { name: string; versions: { version: string; hosts: number }[]; installs: { asset_id: string; hostname: string; version: string; scope: string; user_name: string }[] }

export function SoftwarePage() {
  const { tid } = useTenant();
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const { data, error, loading } = useApi<SwAgg[]>(tpath(tid, `/software?q=${encodeURIComponent(q)}`));
  const detail = useApi<SwVersions>(open ? tpath(tid, `/software/versions?name=${encodeURIComponent(open)}`) : null);

  return (
    <div className="content">
      <PageHead title="Software" sub="Installed software across this company. Version spread shows where hosts lag behind.">
        <input type="search" placeholder="Search software" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search software" />
      </PageHead>
      {error && <Alert>{error}</Alert>}
      <div className={open ? "split" : ""}>
        <div className="card flush">
          {loading && !data ? <Loading /> : !data?.length ? <Empty>No software found.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Name</th><th className="num">Assets</th><th className="num">Versions</th></tr></thead>
                <tbody>
                  {data.map((s) => (
                    <tr key={s.name} className="clickable" onClick={() => setOpen(s.name)}>
                      <td className="wrap">{s.name}<span className="sub">{s.publisher}</span></td>
                      <td className="num">{fmtNum(s.hosts)}</td>
                      <td className="num">{s.versions > 1 ? <strong>{s.versions}</strong> : s.versions}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        {open && (
          <div className="card">
            <div className="panel-title">
              <h2 style={{ margin: 0 }}>{open}</h2>
              <button className="btn sm ghost" onClick={() => setOpen(null)}>Close</button>
            </div>
            {detail.loading && !detail.data ? <Loading /> : detail.data && (
              <div className="stack">
                <div>
                  <h3>Installed versions</h3>
                  <BarList unit="assets" rows={detail.data.versions.map((v) => ({ label: <span className="mono">{v.version || "(none)"}</span>, text: v.version || "(none)", value: v.hosts }))} />
                </div>
                <div>
                  <h3>Installs</h3>
                  <table>
                    <tbody>
                      {detail.data.installs.map((i, n) => (
                        <tr key={n}>
                          <td><Link to={`/t/${tid}/assets/${i.asset_id}`}>{i.hostname}</Link>{i.scope === "user" && <span className="sub">user: {i.user_name}</span>}</td>
                          <td className="mono small">{i.version}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
