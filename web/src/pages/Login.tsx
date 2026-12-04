import { FormEvent, useState } from "react";
import { api, ApiError, Me } from "../api";
import { Alert } from "../components";

export default function Login({ onLoggedIn }: { onLoggedIn: (me: Me) => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const me = await api.post<Me>("/api/v1/auth/login", { email, password, totp_code: needCode ? code : null });
      onLoggedIn(me);
    } catch (err) {
      if (err instanceof ApiError && (err.code === "mfa_required" || err.code === "mfa_invalid")) {
        setNeedCode(true);
        if (err.code === "mfa_invalid") setError(err.message);
      } else {
        setError(err instanceof ApiError ? err.message : "Sign-in failed");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrap">
      <div className="card login">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={30} height={30} />
          VulnMgr
        </div>
        <form onSubmit={submit}>
          {error && <Alert>{error}</Alert>}
          <label className="field">
            Email
            <input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)}
                   required autoFocus disabled={needCode} />
          </label>
          <label className="field">
            Password
            <input type="password" autoComplete="current-password" value={password}
                   onChange={(e) => setPassword(e.target.value)} required disabled={needCode} />
          </label>
          {needCode && (
            <label className="field">
              Authenticator code
              <input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" maxLength={7}
                     value={code} onChange={(e) => setCode(e.target.value)} required autoFocus />
            </label>
          )}
          <button className="btn primary" disabled={busy}>{busy ? "Signing in…" : needCode ? "Verify" : "Sign in"}</button>
          {needCode && (
            <button type="button" className="btn ghost" onClick={() => { setNeedCode(false); setCode(""); setError(null); }}>
              Back
            </button>
          )}
        </form>
      </div>
    </div>
  );
}
