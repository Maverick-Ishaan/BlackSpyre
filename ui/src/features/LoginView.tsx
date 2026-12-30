import { useState, type FormEvent } from "react";

export function LoginView({
  onLogin,
  error,
}: {
  onLogin: (token: string) => Promise<void>;
  error: string | null;
}) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim()) return;
    setBusy(true);
    try {
      await onLogin(token.trim());
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="bs-login-wrap">
      <form className="bs-login-card" onSubmit={(e) => void handleSubmit(e)}>
        <div>
          <div className="bs-brand-title" style={{ fontSize: 18 }}>
            BLACKSPYRE
          </div>
          <div className="bs-brand-sub" style={{ marginTop: 2 }}>
            Adaptive Cyber Defense Platform · Local Console
          </div>
        </div>
        <p style={{ margin: 0, color: "var(--bs-text-2)", fontSize: 12 }}>
          Run <code>blackspyre start</code> for automatic one-time browser sign-in, or enter your
          dedicated local console credential (<code>blackspyre_console_token</code>). Authentication
          sets an HttpOnly, SameSite=Strict session cookie on 127.0.0.1. No credentials are stored
          in frontend source or localStorage.
        </p>
        {error ? (
          <div className="bs-alert bs-alert-error" role="alert">
            {error}
          </div>
        ) : null}
        <label htmlFor="bs-token-input" style={{ fontSize: 11, color: "var(--bs-text-2)" }}>
          Console Access Token
        </label>
        <input
          id="bs-token-input"
          className="bs-input bs-mono"
          type="password"
          autoComplete="off"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="Paste local token"
          required
        />
        <button type="submit" className="bs-btn bs-btn-primary" disabled={busy}>
          {busy ? "Authenticating…" : "Sign In to Console"}
        </button>
      </form>
    </main>
  );
}
