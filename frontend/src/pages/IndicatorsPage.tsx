import { useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";

interface IndicatorItem {
  id: number;
  indicator_type: string;
  platform: string;
  normalized_value: string;
  display_value: string;
  complaint_count: number;
  methods: string[];
}

export function IndicatorsPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [items, setItems] = useState<IndicatorItem[]>([]);
  const [q, setQ] = useState("");
  const [itype, setItype] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = async (search = "", typeFilter = "") => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<{ total: number; items: IndicatorItem[] }>(
        `/indicators?q=${encodeURIComponent(search)}&indicator_type=${encodeURIComponent(typeFilter)}&limit=100`
      );
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load indicators.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Indicators"]} title="Deduplicated Indicators">
      <div className="card" style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <div style={{ flex: 1, minWidth: 220 }}>
          <input
            type="text"
            placeholder="Search indicator value or platform..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
        <div style={{ width: 200 }}>
          <select value={itype} onChange={(e) => setItype(e.target.value)} aria-label="Filter by indicator type">
            <option value="">All types</option>
            <option value="url">URL</option>
            <option value="domain">Domain</option>
            <option value="social">Social Handle / URL</option>
            <option value="email">Email</option>
            <option value="phone">Phone</option>
            <option value="payment_id">Payment ID / UPI / Crypto</option>
            <option value="payment_link">Payment Link</option>
          </select>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => load(q, itype)}>Apply Filter</button>
      </div>

      {error && (
        <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>
      )}

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Platform</th>
              <th>Indicator</th>
              <th>Linked Complaints</th>
              <th>Method(s)</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5} className="empty-state">Loading indicators...</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={5} className="empty-state">No indicators found.</td></tr>
            ) : (
              items.map((ind) => (
                <tr key={ind.id}>
                  <td><span className="badge">{ind.indicator_type}</span></td>
                  <td>{ind.platform || "—"}</td>
                  <td className="mono">{ind.display_value}</td>
                  <td>{ind.complaint_count}</td>
                  <td>{ind.methods.join(", ")}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}
