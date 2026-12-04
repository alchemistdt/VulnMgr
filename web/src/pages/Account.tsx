import { FormEvent, useState } from "react";
import { api } from "../api";
import { useAuth } from "../App";
import { Alert, Badge, PageHead } from "../components";
import { useAction } from "../util";

export default function AccountPage() {
  const { me, refresh } = useAuth();
  return (
    <div className="content">
      <PageHead title="Account & security" sub={`${me.email} · ${me.role.replace("_", " ")}`} />
      <div className="split">
        <TwoFactor enabled={me.mfa_enabled} onChange={refresh} />
        <ChangePassword />
      </div>
    </div>
  );
}

function TwoFactor({ enabled, onChange }: { enabled: boolean; onChange: () => Promise<void> }) {
  const action = useAction();
  const [setup, setSetup] = useState<{ secret: string; qr_data_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");

  const start = () => action.run(async () => setSetup(await api.post("/api/v1/auth/mfa/setup")));
  const enable = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await api.post("/api/v1/auth/mfa/enable", { code });
      setSetup(null);
      setCode("");
      await onChange();
    });
  };
  const disable = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await api.post("/api/v1/auth/mfa/disable", { password });
      setPassword("");
      await onChange();
    });
  };

  return (
    <div className="card">
      <div className="panel-title">
        <h2 style={{ margin: 0 }}>Two-factor authentication</h2>
        {enabled ? <Badge tone="good">On</Badge> : <Badge tone="warning">Off</Badge>}
      </div>
      {action.error && <Alert>{action.error}</Alert>}
      {enabled ? (
        <form className="stack" onSubmit={disable}>
          <p className="ink2 small">Sign-in asks for a code from your authenticator app.</p>
          <label className="field">Confirm password to turn off<input type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
          <div><button className="btn danger" disabled={action.busy}>Turn off</button></div>
        </form>
      ) : setup ? (
        <form className="stack" onSubmit={enable}>
          <p className="ink2 small">Scan with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password…), then enter the 6-digit code.</p>
          <img src={setup.qr_data_uri} alt="Authenticator QR code" width={180} height={180} style={{ background: "#fff", borderRadius: 8, padding: 6 }} />
          <div className="secret">{setup.secret}</div>
          <label className="field">Code<input inputMode="numeric" autoComplete="one-time-code" required maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} /></label>
          <div><button className="btn primary" disabled={action.busy}>Turn on</button></div>
        </form>
      ) : (
        <div className="stack">
          <p className="ink2 small">This panel maps every vulnerable host in your company. Protect it with a second factor.</p>
          <div><button className="btn primary" onClick={start} disabled={action.busy}>Set up</button></div>
        </div>
      )}
    </div>
  );
}

function ChangePassword() {
  const action = useAction();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [done, setDone] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await api.post("/api/v1/auth/password", { current_password: cur, new_password: next });
      setCur("");
      setNext("");
      setDone(true);
    });
  };
  return (
    <div className="card">
      <h2>Change password</h2>
      {action.error && <Alert>{action.error}</Alert>}
      {done && <Alert kind="ok">Password changed. Your other sessions were signed out.</Alert>}
      <form className="stack" onSubmit={submit}>
        <label className="field">Current password<input type="password" required autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} /></label>
        <label className="field">New password (12+ characters)<input type="password" required minLength={12} autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></label>
        <div><button className="btn primary" disabled={action.busy}>Change password</button></div>
      </form>
    </div>
  );
}
