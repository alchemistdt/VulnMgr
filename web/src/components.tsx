import { ReactNode, useState } from "react";
import { Link } from "react-router";
import { fmtNum } from "./util";

// --- icons (inline, stroke = currentColor) ----------------------------------------------
const paths: Record<string, string> = {
  dashboard: "M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z",
  assets: "M4 5h16v10H4zM8 19h8M12 15v4",
  updates: "M21 12a9 9 0 1 1-3-6.7M21 4v5h-5",
  software: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 16.5h7M16.5 13v7",
  agents: "M12 2l8 3v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5z",
  key: "M15 7a4 4 0 1 1-3.9 5H3v3h3v3h3v-3h2.1A4 4 0 0 1 15 7z",
  users: "M16 19v-1a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v1M9 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM22 19v-1a4 4 0 0 0-3-3.9M16 4.1a3 3 0 0 1 0 5.8",
  audit: "M9 4h6M9 4a2 2 0 0 0-2 2H5v15h14V6h-2a2 2 0 0 0-2-2M9 12h6M9 16h4",
  companies: "M3 21h18M5 21V7l7-4 7 4v14M9 21v-4h6v4M9 10h.01M15 10h.01M9 14h.01M15 14h.01",
  account: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0",
  alert: "M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  check: "M20 6L9 17l-5-5",
  x: "M18 6L6 18M6 6l12 12",
  reboot: "M12 3v9M18.4 6.6a9 9 0 1 1-12.8 0",
  clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2",
  skull: "M12 3a8 8 0 0 0-5 14.2V20h10v-2.8A8 8 0 0 0 12 3zM9 12h.01M15 12h.01M10 20v-2M14 20v-2",
  wifi_off: "M2 2l20 20M8.5 16.4a5 5 0 0 1 7 0M5 12.9a10 10 0 0 1 5.2-2.8M19 12.9a10 10 0 0 0-2.1-1.6M2 8.8a15 15 0 0 1 4.3-2.7M22 8.8A15 15 0 0 0 10.7 5M12 20h.01",
  menu: "M3 6h18M3 12h18M3 18h18",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  download: "M12 3v12M7 10l5 5 5-5M4 21h16",
  sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",
};

export function Icon({ name, size = 16 }: { name: keyof typeof paths | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
         strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name] ?? ""} />
    </svg>
  );
}

// --- badges ------------------------------------------------------------------------------
type Tone = "critical" | "serious" | "warning" | "good" | "info" | "muted";

export function Badge({ tone = "muted", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`badge ${tone}`} title={title}>
      <span className="dot" aria-hidden="true" />
      {children}
    </span>
  );
}

const SEVERITY: Record<string, [Tone, string]> = {
  critical: ["critical", "Critical"],
  important: ["serious", "Important"],
  moderate: ["warning", "Moderate"],
  low: ["muted", "Low"],
  unspecified: ["muted", "Unrated"],
  "": ["muted", "Unrated"],
};

export function SeverityBadge({ severity }: { severity: string }) {
  const [tone, label] = SEVERITY[severity] ?? ["muted", severity];
  return <Badge tone={tone}>{label}</Badge>;
}

export function AgentBadge({ online, status }: { online: boolean; status?: string }) {
  if (status && status !== "active") return <Badge tone="muted">{status === "uninstalled" ? "Uninstalled" : "Revoked"}</Badge>;
  return online ? <Badge tone="good">Online</Badge> : <Badge tone="warning">Stale</Badge>;
}

export function ScanBadge({ status, firstScanRunning }: { status: string; firstScanRunning?: boolean }) {
  if (status === "ok") return <Badge tone="good">Scan OK</Badge>;
  if (firstScanRunning) return <Badge tone="info">First scan running</Badge>;
  if (!status || status === "none") return <Badge tone="muted">Not scanned</Badge>;
  const label = { timeout: "Scan timed out", skipped: "Scan skipped", error: "Scan failed" }[status] ?? status;
  return <Badge tone="serious">{label}</Badge>;
}

/** Result of the exact-build check against Microsoft's published fixes. */
export function BuildBadge({ status, latestKb, updatesBehind }: { status: string; latestKb?: string; updatesBehind?: number }) {
  if (status === "current") return <Badge tone="good" title="Build contains every Microsoft security fix">Build current</Badge>;
  if (status === "behind")
    return (
      <Badge tone="serious" title="Microsoft has released security fixes this build does not contain">
        Build behind{latestKb ? `: ${latestKb}` : ""}{updatesBehind && updatesBehind > 1 ? ` (+${updatesBehind - 1})` : ""}
      </Badge>
    );
  if (status === "unknown") return <Badge tone="muted" title="No Microsoft data for this exact Windows version">Build: no Microsoft data</Badge>;
  return null;
}

export const BUILD_REASON_LABEL: Record<string, string> = {
  consistent: "Windows Update agrees",
  reboot_pending: "Installed, waiting for restart",
  esu_only: "Fixes only via ESU",
  wsus_not_approved: "WSUS does not offer it",
  deferred: "Deferred by policy",
  wu_failing: "Windows Update check failing",
  not_offered: "Windows Update does not offer it",
};

// --- layout pieces ---------------------------------------------------------------------
export function PageHead({ title, sub, children }: { title: ReactNode; sub?: ReactNode; children?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {sub && <p>{sub}</p>}
      </div>
      {children && <div className="row">{children}</div>}
    </div>
  );
}

export function Alert({ kind = "error", children }: { kind?: "error" | "warn" | "ok" | "info"; children: ReactNode }) {
  const icon = kind === "ok" ? "check" : "alert";
  return (
    <div className={`alert ${kind}`} role={kind === "error" ? "alert" : "status"}>
      <Icon name={icon} />
      <div>{children}</div>
    </div>
  );
}

export function Loading({ what = "Loading" }: { what?: string }) {
  return <div className="empty">{what}…</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Tile({ label, value, hint, icon, to, tone }: {
  label: string; value: ReactNode; hint?: ReactNode; icon?: string; to?: string; tone?: Tone;
}) {
  const body = (
    <>
      <div className="label">
        {icon && (
          <span style={{ color: !tone || tone === "muted" ? "var(--muted)" : tone === "info" ? "var(--accent)" : `var(--${tone})` }}>
            <Icon name={icon} />
          </span>
        )}
        {label}
      </div>
      <div className="value">{typeof value === "number" ? fmtNum(value) : value}</div>
      {hint && <div className="hint">{hint}</div>}
    </>
  );
  return to ? <Link className="card tile" to={to}>{body}</Link> : <div className="card tile">{body}</div>;
}

export function Tabs<T extends string>({ tabs, value, onChange }: {
  tabs: { id: T; label: string; count?: number }[]; value: T; onChange: (v: T) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={t.id === value} className={`tab ${t.id === value ? "on" : ""}`}
                onClick={() => onChange(t.id)}>
          {t.label}
          {t.count !== undefined && <span className="count">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Pager({ total, limit, offset, onChange }: {
  total: number; limit: number; offset: number; onChange: (offset: number) => void;
}) {
  if (total <= limit && offset === 0) return null;
  return (
    <div className="pager">
      <span>
        {fmtNum(offset + 1)}–{fmtNum(Math.min(offset + limit, total))} of {fmtNum(total)}
      </span>
      <div className="row">
        <button className="btn sm" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</button>
        <button className="btn sm" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
      </div>
    </div>
  );
}

/** Single-series horizontal bars: one hue, value at the tip, hover tooltip, no legend. */
export function BarList({ rows, unit }: {
  rows: { label: ReactNode; text: string; value: number; extra?: ReactNode }[]; unit: string;
}) {
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);
  const max = Math.max(1, ...rows.map((r) => r.value));
  const total = rows.reduce((s, r) => s + r.value, 0);
  return (
    <div className="barlist" onMouseLeave={() => setTip(null)}>
      {rows.map((r, i) => (
        <div key={i} className="barrow" tabIndex={0}
             aria-label={`${r.text}: ${r.value} ${unit}`}
             onMouseMove={(e) => {
               const host = (e.currentTarget.parentElement as HTMLElement).getBoundingClientRect();
               setTip({ x: e.clientX - host.left, y: e.clientY - host.top - 8,
                        text: `${r.text} — ${fmtNum(r.value)} ${unit} (${Math.round((r.value / Math.max(1, total)) * 100)}%)` });
             }}>
          <div className="name" title={r.text}><span className="text">{r.label}</span>{r.extra}</div>
          <div className="track">
            <div className="bar" style={{ width: `${(r.value / max) * 85}%` }} />
            <span className="val">{fmtNum(r.value)}</span>
          </div>
        </div>
      ))}
      {tip && <div className="tooltip" style={{ left: tip.x, top: tip.y }}>{tip.text}</div>}
    </div>
  );
}
