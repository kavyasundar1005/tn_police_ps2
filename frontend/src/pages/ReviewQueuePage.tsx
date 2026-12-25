import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Clock, Download } from "lucide-react";
import { apiFetch, AuthUser, getToken } from "../api/client";
import { PortalShell } from "../components/PortalShell";

interface QueueItem {
  domain_id: number;
  domain_name: string;
  primary_status: string;
  complaint_count: number;
  weighted_score: number | null;
  risk_level: string;
  insufficient_data: boolean;
  human_decision: string;
  action_recommended: string;
}

function riskBadgeClass(level: string): string {
  if (level === "Critical") return "badge badge-critical";
  if (level === "High") return "badge badge-high";
  if (level === "Medium") return "badge badge-medium";
  return "badge badge-low";
}

export function ReviewQueuePage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [items, setItems] = useState<QueueItem[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<{ items: QueueItem[] }>("/reviews/queue")
      .then((r) => setItems(r.items))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load review queue."))
      .finally(() => setLoading(false));
  }, []);

  const handleExport = async () => {
    const token = getToken();
    const resp = await fetch("/api/v1/exports/consolidated.csv", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) return;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "consolidated_records.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <PortalShell
      user={user}
      onLogout={onLogout}
      breadcrumbs={["Home", "Review Queue"]}
      title="Priority Review Queue"
      headerAction={
        <button type="button" className="btn btn-primary" onClick={handleExport}>
          <Download size={16} /> Export CSV
        </button>
      }
    >
      {error && <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Domain</th>
              <th>Status</th>
              <th>Complaints</th>
              <th>Weighted Score</th>
              <th>Risk Level</th>
              <th>Human Decision</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={7} className="empty-state">Loading queue...</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={7} className="empty-state">No domains in review queue.</td></tr>
            ) : (
              items.map((r) => (
                <tr key={r.domain_id}>
                  <td className="mono">{r.domain_name}</td>
                  <td><span className="badge">{r.primary_status}</span></td>
                  <td>{r.complaint_count}</td>
                  <td>
                    {r.weighted_score === null ? "—" : r.weighted_score}
                    {r.insufficient_data && <span className="muted" style={{ fontSize: 12 }}> (Insufficient data)</span>}
                  </td>
                  <td><span className={riskBadgeClass(r.risk_level)}><Clock size={12} /> {r.risk_level}</span></td>
                  <td>{r.human_decision}</td>
                  <td><Link to={`/websites/${r.domain_id}`}>Open</Link></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}
