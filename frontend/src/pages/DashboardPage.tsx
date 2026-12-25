import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Check, Clock, FileText, Globe, SearchCode, Upload } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";
import { useI18n } from "../i18n";

interface SummaryData {
  total_batches: number;
  total_complaints: number;
  total_indicators: number;
  total_domains: number;
  pending_review: number;
  critical_or_high: number | null;
  active_alerts: number | null;
  indicator_breakdown: Record<string, number>;
  recent_batches: Array<{
    id: number;
    original_filename: string;
    total_rows: number;
    accepted_rows: number;
    rejected_rows: number;
    status: string;
    created_at: string;
  }>;
}

export function DashboardPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const { t } = useI18n();
  const [data, setData] = useState<SummaryData | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<SummaryData>("/dashboard/summary");
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard summary.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const maxBar = data
    ? Math.max(1, ...Object.values(data.indicator_breakdown))
    : 1;

  return (
    <PortalShell
      user={user}
      onLogout={onLogout}
      breadcrumbs={["Home", "Dashboard"]}
      title="Intelligence Dashboard"
      headerAction={
        (user.role === "Admin" || user.role === "Analyst") && (
          <Link to="/upload" className="btn btn-primary">
            <Upload size={16} aria-hidden="true" />
            {t.nav.upload}
          </Link>
        )
      }
    >
      <div className="alert-box">
        <AlertTriangle size={16} aria-hidden="true" />
        <span>{t.disclaimer}</span>
      </div>

      {loading && <div className="card">Loading dashboard metrics...</div>}
      {error && (
        <div className="alert-box alert-error" role="alert">
          <AlertTriangle size={16} />
          <span>{error}</span>
          <button type="button" className="btn" onClick={load} style={{ marginLeft: "auto" }}>
            Retry
          </button>
        </div>
      )}

      {data && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label"><Globe size={15} /> Total Websites</div>
              <div className="kpi-value">{data.total_domains}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label"><FileText size={15} /> Complaints Ingested</div>
              <div className="kpi-value">{data.total_complaints}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label"><SearchCode size={15} /> Unique Indicators</div>
              <div className="kpi-value">{data.total_indicators}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label"><Clock size={15} /> Critical / High Risk</div>
              <div className="kpi-value" style={{ fontSize: 18 }}>
                {data.critical_or_high === null ? "Not checked (Phase 3)" : data.critical_or_high}
              </div>
            </div>
          </div>

          <div className="two-col-grid">
            <section className="card">
              <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Extracted Indicator Breakdown</h2>
              {Object.keys(data.indicator_breakdown).length === 0 ? (
                <div className="empty-state">No indicators extracted yet. Upload an NCRP CSV or XLSX file to begin.</div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {Object.entries(data.indicator_breakdown).map(([type, count]) => (
                    <div key={type}>
                      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 3 }}>
                        <span style={{ textTransform: "uppercase", fontWeight: 600 }}>{type}</span>
                        <span className="mono">{count}</span>
                      </div>
                      <div style={{ height: 10, background: "#F3EEE6", border: "1px solid #D8D2C8" }}>
                        <div
                          style={{
                            height: "100%",
                            width: `${(count / maxBar) * 100}%`,
                            background: "#7A1F2B",
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="card">
              <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Recent Ingestion Batches</h2>
              {data.recent_batches.length === 0 ? (
                <div className="empty-state">
                  No batches uploaded yet.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>File</th>
                        <th>Accepted</th>
                        <th>Rejected</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_batches.map((b) => (
                        <tr key={b.id}>
                          <td>{b.original_filename}</td>
                          <td>{b.accepted_rows}</td>
                          <td>{b.rejected_rows}</td>
                          <td>
                            <span className="badge badge-completed">
                              <Check size={13} aria-hidden="true" />
                              {b.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </PortalShell>
  );
}
