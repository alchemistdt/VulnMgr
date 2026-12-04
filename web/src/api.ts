// Typed client for the VulnMgr panel API. Every call carries the CSRF header the server requires.

export class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string) {
    super(message);
  }
}

type Detail = string | { code?: string; message?: string } | { msg: string }[] | undefined;

function detailMessage(detail: Detail, fallback: string): { message: string; code?: string } {
  if (typeof detail === "string") return { message: detail };
  if (Array.isArray(detail)) return { message: detail.map((d) => d.msg).join("; ") || fallback };
  if (detail && typeof detail === "object") return { message: detail.message ?? fallback, code: detail.code };
  return { message: fallback };
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: { "X-VM-CSRF": "1", ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let detail: Detail;
    try {
      detail = (await res.json()).detail;
    } catch {
      /* non-JSON error */
    }
    const { message, code } = detailMessage(detail, `${res.status} ${res.statusText}`);
    if (res.status === 401 && !path.startsWith("/api/v1/auth/login")) {
      window.dispatchEvent(new Event("vm:unauthorized"));
    }
    throw new ApiError(res.status, message, code);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
};

export const tpath = (tenantId: string, rest = "") => `/api/v1/tenants/${tenantId}${rest}`;

// --- types -----------------------------------------------------------------------

export type Role = "viewer" | "analyst" | "company_admin" | "platform_admin";
export const ROLE_RANK: Record<Role, number> = { viewer: 0, analyst: 1, company_admin: 2, platform_admin: 3 };

export interface TenantRef {
  id: string;
  name: string;
  is_active: boolean;
}

export interface Me {
  id: string;
  email: string;
  name: string;
  role: Role;
  tenant_id: string | null;
  mfa_enabled: boolean;
  tenants: TenantRef[];
}

export interface Tenant extends TenantRef {
  created_at: string;
  heartbeat_interval_sec: number;
  scan_interval_sec: number;
  wu_online_scan: boolean;
  asset_count: number | null;
}

export interface AgentInfo {
  id: string;
  asset_id: string;
  hostname?: string;
  status: "active" | "revoked" | "uninstalled";
  version: string;
  build: string;
  enrolled_at: string | null;
  last_seen_at: string | null;
  last_ip: string;
  last_scan_at: string | null;
  last_scan_status: string;
  queued_reports: number;
  scan_requested: boolean;
  online: boolean;
}

export interface AssetSummary {
  id: string;
  hostname: string;
  fqdn: string;
  domain: string;
  os_name: string;
  os_version: string;
  is_eol: boolean;
  eol_date: string | null;
  missing_required: number;
  missing_critical: number;
  missing_total: number;
  software_count: number;
  reboot_pending: boolean;
  wu_last_scan_status: string;
  wu_last_success_at: string | null;
  last_inventory_at: string | null;
  criticality: number;
  tags: string[];
  ip_addresses: string[];
  agent: AgentInfo | null;
  msrc_status: "" | "current" | "behind" | "unknown" | "no_data";
  msrc_reason: string;
  msrc_open_cves: number;
  msrc_exploited: number;
  msrc_latest_kb: string;
  msrc_updates_behind: number;
}

/** Exact-build check against Microsoft's Security Update Guide. */
export interface BuildCheck {
  status: AssetSummary["msrc_status"];
  reason: string;
  reason_text?: string;
  host_version: string;
  products: string[];
  latest_kb: string;
  latest_build: string;
  latest_release: string | null;
  level_kb: string;
  level_release: string | null;
  hotpatch: boolean;
  updates_behind: number;
  open_cves: number;
  critical_cves: number;
  exploited_cves: number;
  max_severity: string;
  max_cvss: number | null;
  missing_kbs: { kb: string; fixed_build: string; release_date: string | null; cves: number }[];
  note: string;
  checked_at?: string;
}

export interface CveRow {
  cve: string;
  title: string;
  severity: string;
  cvss: number | null;
  exploited: boolean;
  publicly_disclosed: boolean;
  kb: string;
  fixed_build: string;
  release_date: string | null;
}

export interface MsrcStatus {
  enabled: boolean;
  documents: number;
  fix_rows: number;
  latest_release: string | null;
  last_fetched_at: string | null;
  running: boolean;
  last_error: string;
  months: number;
}

export interface NetIf {
  name: string;
  mac: string;
  ips: string[];
}

export interface AssetDetail extends AssetSummary {
  part_of_domain: boolean;
  os_caption: string;
  os_edition: string;
  os_display_version: string;
  os_build: number | null;
  os_ubr: number | null;
  os_install_type: string;
  os_arch: string;
  os_install_date: string | null;
  os_product: string;
  eol_note: string;
  manufacturer: string;
  model: string;
  serial: string;
  interfaces: NetIf[];
  last_boot_at: string | null;
  reboot_reasons: string[];
  wu_source: string;
  wu_server: string;
  wu_config: Record<string, unknown>;
  wu_last_scan_at: string | null;
  wu_last_error: string;
  notes: string;
  first_seen_at: string | null;
  agents: AgentInfo[];
  os_kernel_version: string;
  msrc: Partial<BuildCheck>;
}

export interface MissingUpdate {
  id: string;
  update_id: string;
  kb: string;
  title: string;
  classification: string;
  msrc_severity: string;
  is_security: boolean;
  is_required: boolean;
  browse_only: boolean;
  is_hidden: boolean;
  is_downloaded: boolean;
  reboot_required: boolean;
  released_at: string | null;
  cves: string[];
  products: string[];
  sources: string[];
  support_url: string;
  first_seen_at: string | null;
}

export interface InstalledUpdate {
  kb: string;
  title: string;
  installed_at: string | null;
  source: string;
  result: string;
  description: string;
}

export interface SoftwareRow {
  id: string;
  name: string;
  version: string;
  publisher: string;
  install_date: string;
  install_location: string;
  scope: string;
  user_name: string;
  arch: string;
  source: string;
  product_code: string;
  extra: Record<string, string>;
  first_seen_at: string | null;
}

export interface Finding {
  id: string;
  asset_id: string;
  type: string;
  key: string;
  title: string;
  severity: string;
  status: "open" | "fixed" | "risk_accepted";
  first_seen_at: string | null;
  last_seen_at: string | null;
  fixed_at: string | null;
  reopened_count: number;
  details: Record<string, unknown>;
  age_days: number;
}

export interface ReportRow {
  id: string;
  received_at: string | null;
  collected_at: string | null;
  status: string;
  wu_status: string;
  size_compressed: number;
  size_raw: number;
  processing_ms: number;
  scan_duration_ms: number;
  error: string;
}

export interface Summary {
  assets_total: number;
  assets_online: number;
  assets_stale: number;
  assets_missing_required: number;
  assets_missing_critical: number;
  assets_reboot_pending: number;
  assets_eol: number;
  assets_wu_failing: number;
  assets_never_scanned: number;
  assets_compliant: number;
  assets_behind_build: number;
  assets_build_unexplained: number;
  assets_exploited_cves: number;
  open_findings: Record<string, number>;
  fixed_last_30d: number;
  mttr_days_90d: number | null;
  oldest_open_finding_at: string | null;
  top_missing_updates: { kb: string; title: string; severity: string; hosts: number }[];
  os_breakdown: { os_name: string; is_eol: boolean; count: number }[];
  stale_after_days: number;
}

export interface FleetUpdate {
  kb: string;
  title: string;
  classification: string;
  severity: string;
  is_required: boolean;
  hosts: number;
  released_at: string | null;
  first_seen_at: string | null;
}

export interface EnrollmentKey {
  id: string;
  name: string;
  key_prefix: string;
  status: "active" | "revoked" | "expired" | "exhausted";
  created_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  max_agents: number | null;
  use_count: number;
  last_used_at: string | null;
  is_default: boolean;
  key?: string;
}

export interface AgentBuild {
  build: string;
  file: string;
  description: string;
  available: boolean;
}

export interface UserRow {
  id: string;
  email: string;
  name: string;
  role: Role;
  is_active: boolean;
  mfa_enabled: boolean;
  created_at: string | null;
  last_login_at: string | null;
  locked: boolean;
}

export interface AuditRow {
  id: number;
  created_at: string | null;
  actor: string;
  actor_name: string;
  action: string;
  target_type: string;
  target_id: string;
  details: Record<string, unknown>;
  ip: string;
  tenant_id: string | null;
}

export interface Page<T> {
  total: number;
  items: T[];
}
