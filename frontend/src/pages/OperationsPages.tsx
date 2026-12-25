import { useEffect, useState } from "react";
import { AlertTriangle, Bell, FileWarning, Network, Settings } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";

export function GraphPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [data, setData] = useState<{ nodes: Array<{ id: string; type: string; label: string }>; edges: Array<{ id: number; source: string; target: string; edge_type: string; edge_date: string }> } | null>(null);
  const [includeCdn, setIncludeCdn] = useState(false);

  useEffect(() => {
    apiFetch<typeof data>(`/graph?include_shared_cdn=${includeCdn}`)
      .then((r) => setData(r))
      .catch(() => setData({ nodes: [], edges: [] }));
  }, [includeCdn]);

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Relationship Graph"]} title="Infrastructure Relationship Graph">
      <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span><Network size={16} /> Shared CDN addresses are excluded from clustering by default.</span>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <input type="checkbox" checked={includeCdn} onChange={(e) => setIncludeCdn(e.target.checked)} />
          Include shared CDN edges
        </label>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Source Node</th>
              <th>Edge Type</th>
              <th>Target Node</th>
              <th>Edge Date</th>
            </tr>
          </thead>
          <tbody>
            {!data || data.edges.length === 0 ? (
              <tr><td colSpan={4} className="empty-state">No infrastructure edges recorded yet.</td></tr>
            ) : (
              data.edges.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{e.source}</td>
                  <td><span className="badge">{e.edge_type}</span></td>
                  <td className="mono">{e.target}</td>
                  <td className="mono">{e.edge_date}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}

export function MonitoringPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [alerts, setAlerts] = useState<Array<{ id: number; domain_id: number; change_type: string; created_at: string }>>([]);
  const [schedules, setSchedules] = useState<Array<{ id: number; domain_id: number; interval_minutes: number; is_active: boolean }>>([]);

  useEffect(() => {
    apiFetch<{ items: typeof alerts }>("/monitoring/alerts").then((r) => setAlerts(r.items)).catch(() => undefined);
    apiFetch<{ items: typeof schedules }>("/monitoring/schedules").then((r) => setSchedules(r.items)).catch(() => undefined);
  }, []);

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Monitoring & Alerts"]} title="Monitoring & Change Alerts">
      <div className="two-col-grid">
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}><Bell size={15} /> Active Alerts ({alerts.length})</h2>
          {alerts.length === 0 ? (
            <div className="empty-state">No change alerts recorded.</div>
          ) : (
            <ul>{alerts.map((a) => <li key={a.id} className="mono">{a.change_type} (Domain #{a.domain_id})</li>)}</ul>
          )}
        </section>
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Monitoring Schedules ({schedules.length})</h2>
          {schedules.length === 0 ? (
            <div className="empty-state">No monitoring schedules configured.</div>
          ) : (
            <ul>{schedules.map((s) => <li key={s.id}>Domain #{s.domain_id} — every {s.interval_minutes} min</li>)}</ul>
          )}
        </section>
      </div>
    </PortalShell>
  );
}

export function NoticesPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [notices, setNotices] = useState<Array<{ id: number; domain_id: number; target_url_or_handle: string; unlawful_act: string; signatory_rank: string; status: string }>>([]);

  useEffect(() => {
    apiFetch<{ items: typeof notices }>("/notices").then((r) => setNotices(r.items)).catch(() => undefined);
  }, []);

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Notices & Reports"]} title="Draft Section 79(3)(b) Notices">
      <div className="alert-box alert-warning">
        <FileWarning size={16} />
        <span>All notice templates are marked <strong>for legal review</strong>. Notices are generated as drafts only for human-verified items and are never sent automatically.</span>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Domain ID</th>
              <th>Target URL / Handle</th>
              <th>Unlawful Act</th>
              <th>Signatory Rank</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {notices.length === 0 ? (
              <tr><td colSpan={6} className="empty-state">No draft notices generated yet. Verify a domain in the Review Queue first.</td></tr>
            ) : (
              notices.map((n) => (
                <tr key={n.id}>
                  <td>{n.id}</td>
                  <td>{n.domain_id}</td>
                  <td className="mono">{n.target_url_or_handle}</td>
                  <td>{n.unlawful_act}</td>
                  <td>{n.signatory_rank}</td>
                  <td><span className="badge">{n.status} (for legal review)</span></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}

export function AdminPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [rules, setRules] = useState<Array<{ id: number; rule_code: string; group_name: string; name: string; weight: number; required_check: string; is_active: boolean; version: number }>>([]);
  const [error, setError] = useState("");
  const allowed = user.role === "Admin" || user.role === "Reviewer";

  useEffect(() => {
    if (!allowed) return;
    apiFetch<{ items: typeof rules }>("/admin/rules")
      .then((r) => setRules(r.items))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load rules."));
  }, [allowed]);

  if (!allowed) {
    return (
      <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Admin"]} title="Admin Configuration">
        <div className="alert-box alert-error"><AlertTriangle size={16} /><span>Permission denied.</span></div>
      </PortalShell>
    );
  }

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Admin Configuration"]} title="Declarative Rules & Admin Configuration">
      {error && <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>}
      <p className="muted"><Settings size={14} /> Rules are stored as declarative versioned data ({rules.length} active/seeded rules).</p>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Code</th>
              <th>Group</th>
              <th>Rule Name</th>
              <th>Weight</th>
              <th>Required Check</th>
              <th>Version</th>
              <th>Active</th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id}>
                <td className="mono">{r.rule_code}</td>
                <td><span className="badge">{r.group_name}</span></td>
                <td>{r.name}</td>
                <td>{r.weight}</td>
                <td className="mono">{r.required_check}</td>
                <td>v{r.version}</td>
                <td>{r.is_active ? "Yes" : "No"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}
