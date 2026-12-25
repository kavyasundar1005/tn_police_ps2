import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, Eye, EyeOff, Info, Lock } from "lucide-react";
import { apiFetch, AuthUser, setAuth } from "../api/client";
import { PortalShell } from "../components/PortalShell";
import { useI18n } from "../i18n";

export function LoginPage({ onLogin }: { onLogin: (user: AuthUser) => void }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    if (!username.trim() || !password) {
      setError("Please enter both username and password.");
      return;
    }
    setLoading(true);
    try {
      const res = await apiFetch<{ access_token: string; user: AuthUser }>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: username.trim(), password }),
      });
      setAuth(res.access_token, res.user);
      onLogin(res.user);
      navigate("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign in failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <PortalShell user={null}>
      <div className="login-container">
        <section className="card card-gold-top login-card" aria-labelledby="login-heading">
          <h1 id="login-heading" style={{ marginTop: 0, display: "flex", alignItems: "center", gap: 8, color: "#4E121A", fontSize: 20 }}>
            <Lock size={19} aria-hidden="true" />
            {t.signIn}
          </h1>
          <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>
            {t.authorisedOnly}
          </p>

          {error && (
            <div className="alert-box alert-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>
            <div className="form-field">
              <label htmlFor="username">{t.username}</label>
              <input
                id="username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div className="form-field">
              <label htmlFor="password">{t.password}</label>
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="btn"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%", justifyContent: "center", marginTop: 6 }}
              disabled={loading || !username.trim() || !password}
            >
              {loading ? "Signing in..." : t.signIn}
            </button>
          </form>

          <div className="alert-box" style={{ marginTop: 16, marginBottom: 0 }}>
            <Info size={16} aria-hidden="true" />
            <span style={{ fontSize: 12 }}>{t.auditNotice}</span>
          </div>
        </section>
      </div>
    </PortalShell>
  );
}
