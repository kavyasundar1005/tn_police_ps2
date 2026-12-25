import { useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";

interface ComplaintItem {
  id: number;
  external_complaint_id: string;
  crime_category: string;
  reported_date: string;
  crime_additional_info_preview: string;
  indicator_count: number;
}

export function ComplaintsPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [items, setItems] = useState<ComplaintItem[]>([]);
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = async (search = "") => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<{ total: number; items: ComplaintItem[] }>(
        `/complaints?q=${encodeURIComponent(search)}&limit=50`
      );
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load complaints.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Complaints"]} title="Ingested Complaints">
      <div className="card" style={{ display: "flex", gap: 10 }}>
        <input
          type="text"
          placeholder="Search complaint ID, category, or description..."
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <button type="button" className="btn btn-primary" onClick={() => load(q)}>Search</button>
      </div>

      {error && (
        <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>
      )}

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Complaint ID</th>
              <th>Category</th>
              <th>Date</th>
              <th>Indicators</th>
              <th>Additional Information Preview</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5} className="empty-state">Loading complaints...</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={5} className="empty-state">No complaints found.</td></tr>
            ) : (
              items.map((c) => (
                <tr key={c.id}>
                  <td className="mono">{c.external_complaint_id}</td>
                  <td>{c.crime_category || "Unknown"}</td>
                  <td>{c.reported_date || "Unknown"}</td>
                  <td>{c.indicator_count}</td>
                  <td>{c.crime_additional_info_preview}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}
