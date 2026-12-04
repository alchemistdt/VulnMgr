import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { BrowserRouter, Navigate, NavLink, Outlet, Route, Routes, useLocation, useNavigate, useParams } from "react-router";
import { api, Me, Role, ROLE_RANK } from "./api";
import { Icon, Loading } from "./components";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Assets from "./pages/Assets";
import AssetDetailPage from "./pages/AssetDetail";
import { SoftwarePage, UpdatesPage } from "./pages/Fleet";
import { AgentsPage, AuditPage, CompaniesPage, EnrollmentPage, UsersPage } from "./pages/Admin";
import AccountPage from "./pages/Account";

// --- auth context ----------------------------------------------------------------------
interface AuthCtx {
  me: Me;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}
const Ctx = createContext<AuthCtx | null>(null);
export const useAuth = () => useContext(Ctx)!;

export function useTenant() {
  const { tenantId } = useParams();
  const { me } = useAuth();
  return {
    tid: tenantId!,
    tenant: me.tenants.find((t) => t.id === tenantId),
    can: (r: Role) => ROLE_RANK[me.role] >= ROLE_RANK[r],
  };
}

function defaultTenant(me: Me): string | null {
  return me.tenant_id ?? me.tenants[0]?.id ?? null;
}

// --- theme -------------------------------------------------------------------------------
type Theme = "system" | "light" | "dark";
function readTheme(): Theme {
  try {
    const t = localStorage.getItem("vm-theme");
    return t === "light" || t === "dark" ? t : "system";
  } catch {
    return "system";
  }
}
function applyTheme(t: Theme) {
  if (t === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem("vm-theme", t);
  } catch {
    /* storage unavailable */
  }
}

// --- app ---------------------------------------------------------------------------------
export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  const refresh = useCallback(async () => {
    try {
      setMe(await api.get<Me>("/api/v1/auth/me"));
    } catch {
      setMe(null);
    }
  }, []);
  const logout = useCallback(async () => {
    try {
      await api.post("/api/v1/auth/logout");
    } finally {
      setMe(null);
    }
  }, []);

  useEffect(() => {
    applyTheme(readTheme());
    refresh();
    const onUnauthorized = () => setMe(null);
    window.addEventListener("vm:unauthorized", onUnauthorized);
    return () => window.removeEventListener("vm:unauthorized", onUnauthorized);
  }, [refresh]);

  if (me === undefined) return <Loading />;
  if (me === null) return <Login onLoggedIn={setMe} />;

  const can = (r: Role) => ROLE_RANK[me.role] >= ROLE_RANK[r];
  return (
    <Ctx.Provider value={{ me, refresh, logout }}>
      <BrowserRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<Home />} />
            <Route path="account" element={<AccountPage />} />
            {can("platform_admin") && <Route path="companies" element={<CompaniesPage />} />}
            <Route path="t/:tenantId" element={<TenantGuard />}>
              <Route index element={<Navigate to="dashboard" replace />} />
              <Route path="dashboard" element={<Dashboard />} />
              <Route path="assets" element={<Assets />} />
              <Route path="assets/:assetId" element={<AssetDetailPage />} />
              <Route path="updates" element={<UpdatesPage />} />
              <Route path="software" element={<SoftwarePage />} />
              <Route path="agents" element={<AgentsPage />} />
              {can("company_admin") && (
                <>
                  <Route path="enrollment" element={<EnrollmentPage />} />
                  <Route path="users" element={<UsersPage />} />
                  <Route path="audit" element={<AuditPage />} />
                </>
              )}
            </Route>
            <Route path="*" element={<div className="content"><h1>Page not found</h1></div>} />
          </Route>
        </Routes>
      </BrowserRouter>
    </Ctx.Provider>
  );
}

function Home() {
  const { me } = useAuth();
  const tid = defaultTenant(me);
  if (tid) return <Navigate to={`/t/${tid}/dashboard`} replace />;
  if (me.role === "platform_admin") return <Navigate to="/companies" replace />;
  return <div className="content"><h1>No company assigned</h1><p className="ink2">Ask an administrator to add you to a company.</p></div>;
}

function TenantGuard() {
  const { tenantId } = useParams();
  const { me } = useAuth();
  if (!me.tenants.some((t) => t.id === tenantId)) {
    return <div className="content"><h1>Company not found</h1></div>;
  }
  return <Outlet />;
}

function Layout() {
  const { me, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [navOpen, setNavOpen] = useState(false);
  const [theme, setTheme] = useState<Theme>(readTheme());
  const tid = location.pathname.match(/^\/t\/([^/]+)/)?.[1] ?? defaultTenant(me);
  const can = (r: Role) => ROLE_RANK[me.role] >= ROLE_RANK[r];

  useEffect(() => setNavOpen(false), [location.pathname]);

  const switchTenant = (id: string) => {
    const section = location.pathname.split("/")[3] || "dashboard";
    navigate(`/t/${id}/${section}`);
  };
  const cycleTheme = () => {
    const next: Theme = theme === "system" ? "light" : theme === "light" ? "dark" : "system";
    setTheme(next);
    applyTheme(next);
  };

  const link = (to: string, icon: string, label: string) => (
    <NavLink to={to} className={({ isActive }) => (isActive ? "active" : "")}>
      <Icon name={icon} />
      {label}
    </NavLink>
  );

  return (
    <div className={`shell ${navOpen ? "nav-open" : ""}`}>
      <aside className="sidebar" onClick={(e) => e.target === e.currentTarget && setNavOpen(false)}>
        <div className="brand">
          <img src="/favicon.svg" alt="" />
          VulnMgr
        </div>
        <nav className="nav">
          {tid && (
            <>
              <div className="nav-section">Exposure</div>
              {link(`/t/${tid}/dashboard`, "dashboard", "Dashboard")}
              {link(`/t/${tid}/assets`, "assets", "Assets")}
              {link(`/t/${tid}/updates`, "updates", "Missing updates")}
              {link(`/t/${tid}/software`, "software", "Software")}
              <div className="nav-section">Manage</div>
              {link(`/t/${tid}/agents`, "agents", "Agents")}
              {can("company_admin") && link(`/t/${tid}/enrollment`, "key", "Deploy agents")}
              {can("company_admin") && link(`/t/${tid}/users`, "users", "Users")}
              {can("company_admin") && link(`/t/${tid}/audit`, "audit", "Audit log")}
            </>
          )}
          {can("platform_admin") && (
            <>
              <div className="nav-section">Platform</div>
              {link("/companies", "companies", "Companies")}
            </>
          )}
          <div className="nav-section">You</div>
          {link("/account", "account", "Account & security")}
        </nav>
        <div className="sidebar-foot">Read-only agents · v0.1.0</div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="row">
            <button className="btn ghost menu-btn" aria-label="Open navigation" onClick={() => setNavOpen(true)}>
              <Icon name="menu" />
            </button>
            {me.tenants.length > 0 && (
              <label className="tenant-switch">
                Company
                <select value={tid ?? ""} onChange={(e) => switchTenant(e.target.value)} aria-label="Company">
                  {!tid && <option value="">Select…</option>}
                  {me.tenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}{t.is_active ? "" : " (disabled)"}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
          <div className="user">
            <button className="btn ghost sm" onClick={cycleTheme} title={`Theme: ${theme}`} aria-label={`Theme: ${theme}`}>
              <Icon name={theme === "dark" ? "moon" : theme === "light" ? "sun" : "dashboard"} />
              <span className="small">{theme}</span>
            </button>
            <span className="nowrap" title={me.role}>{me.name || me.email}</span>
            <button className="btn sm" onClick={logout}>Sign out</button>
          </div>
        </header>
        <Outlet />
      </div>
    </div>
  );
}
