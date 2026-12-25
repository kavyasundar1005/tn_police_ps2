import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { AlertTriangle, Clock, Globe } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";
import { useI18n } from "../i18n";

interface DomainListItem {
  id: number;
  domain_name: string;
  primary_status: string;
  is_social_profile: boolean;
  complaint_count: number;
  risk_level: string;
  blacklist_status: string;
  human_verification: string;
}

interface DomainDetail {
  id: number;
  domain_name: string;
  punycode_name: string;
  primary_status: string;
  all_statuses: string[];
  blacklist_status: string;
  blacklist_detail: string;
  domain_age_days: number | null;
  hosting_ip: string;
  risk_level: string;
  weighted_score: number | null;
  red_flag_pct: number | null;
  ai_website_type: string;
  ai_fraud_type: string;
  human_verification: string;
  action_recommended: string;
  linked_complaints: Array<{
    id: number;
    external_complaint_id: string;
    crime_category: string;
    reported_date: string;
    source_field: string;
    raw_excerpt: string;
  }>;
  linked_indicators: Array<{
    id: number;
    indicator_type: string;
    display_value: string;
    platform: string;
    method: string;
    defanged_restored: boolean;
  }>;
  phase_status: Record<string, string>;
}

export function DomainsListPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [items, setItems] = useState<DomainListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    apiFetch<{ items: DomainListItem[] }>("/domains?limit=100")
      .then((r) => setItems(r.items))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load domains."))
      .finally(() => setLoading(false));
  }, []);

  return (
    <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Website Records"]} title="Website Records">
      {error && <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Domain</th>
              <th>Status</th>
              <th>Complaints</th>
              <th>Blacklist</th>
              <th>Risk Level</th>
              <th>Human Verification</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={7} className="empty-state">Loading website records...</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={7} className="empty-state">No domains extracted yet.</td></tr>
            ) : (
              items.map((d) => (
                <tr key={d.id}>
                  <td className="mono">{d.domain_name}</td>
                  <td><span className="badge">{d.primary_status}</span></td>
                  <td>{d.complaint_count}</td>
                  <td>{d.blacklist_status}</td>
                  <td><span className="badge badge-low"><Clock size={12} /> {d.risk_level}</span></td>
                  <td>{d.human_verification}</td>
                  <td><Link to={`/websites/${d.id}`}>Open record</Link></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}

const TABS = ["capture", "domain", "payment", "risk", "evidence"] as const;

export function WebsiteRecordPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const { t } = useI18n();
  const { domainId } = useParams();
  const [record, setRecord] = useState<DomainDetail | null>(null);
  const [activeTab, setActiveTab] = useState<(typeof TABS)[number]>("capture");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setLoading(true);
    apiFetch<DomainDetail>(`/domains/${domainId}`)
      .then((r) => setRecord(r))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load website record."))
      .finally(() => setLoading(false));
  }, [domainId]);

  return (
    <PortalShell
      user={user}
      onLogout={onLogout}
      breadcrumbs={["Home", "Website Records", record?.domain_name || String(domainId)]}
      title={record ? record.domain_name : "Website Record"}
    >
      {loading && <div className="card">Loading website record...</div>}
      {error && <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>}

      {record && (
        <>
          <div className="alert-box">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{t.disclaimer}</span>
          </div>

          <section className="card card-gold-top">
            <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center", marginBottom: 12 }}>
              <span className="badge"><Globe size={13} /> Primary Status: {record.primary_status}</span>
              <span className="badge badge-low"><Clock size={13} /> Risk: {record.risk_level}</span>
              <span className="badge">Blacklist: {record.blacklist_status}</span>
              <span className="badge">Human Review: {record.human_verification}</span>
            </div>
            <div className="two-col-grid" style={{ fontSize: 14 }}>
              <div><strong>Complaint IDs:</strong> {record.linked_complaints.map((c) => c.external_complaint_id).join(", ") || "None"}</div>
              <div><strong>Punycode:</strong> <span className="mono">{record.punycode_name}</span></div>
              <div><strong>Domain Age:</strong> {record.domain_age_days ?? "Unknown"}</div>
              <div><strong>Hosting / IP:</strong> {record.hosting_ip}</div>
              <div><strong>AI Website / Fraud Type:</strong> {record.ai_website_type} / {record.ai_fraud_type}</div>
              <div><strong>Action Recommended:</strong> {record.action_recommended}</div>
            </div>
          </section>

          <div className="tabs-bar" role="tablist" aria-label="Website record sections">
            {TABS.map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={activeTab === tab}
                className={`tab-btn ${activeTab === tab ? "active" : ""}`}
                onClick={() => setActiveTab(tab)}
              >
                {tab.charAt(0).toUpperCase() + tab.slice(1)}
              </button>
            ))}
          </div>

          <section className="card" role="tabpanel">
            <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A", textTransform: "capitalize" }}>
              {activeTab} Details
            </h2>
            <div className="alert-box">
              <Clock size={16} aria-hidden="true" />
              <span>{record.phase_status[activeTab]}</span>
            </div>
          </section>

          <section className="card">
            <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Linked Complaints (Phase 1 Extraction)</h2>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Complaint ID</th>
                    <th>Category</th>
                    <th>Date</th>
                    <th>Source Field</th>
                    <th>Excerpt</th>
                  </tr>
                </thead>
                <tbody>
                  {record.linked_complaints.map((c) => (
                    <tr key={c.id}>
                      <td className="mono">{c.external_complaint_id}</td>
                      <td>{c.crime_category || "Unknown"}</td>
                      <td>{c.reported_date || "Unknown"}</td>
                      <td className="mono">{c.source_field}</td>
                      <td>{c.raw_excerpt}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </PortalShell>
  );
}
