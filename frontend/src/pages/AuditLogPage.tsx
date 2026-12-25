import { useEffect, useState } from "react";
import { AlertTriangle, Check, ShieldCheck } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";
import { useI18n } from "../i18n";

interface AuditEntry {
  id: number;
  timestamp: string;
  actor_user_id: number | null;
  action: string;
  entity_type: string;
  entity_id: string | null;
  entry_hash: string;
}

export function AuditLogPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const { t } = useI18n();
  const [items, setItems] = useState<AuditEntry[]>([]);
  const [error, setError] = useState("");
  const [verifyMsg, setVerifyMsg] = useState("");
  const canView = ["Admin", "Reviewer", "Authorised Signatory"].includes(user.role);

  useEffect(() => {
    if (!canView) return;
    apiFetch<{ items: AuditEntry[] }>("/audit-logs?limit=50")
      .then((r) => setItems(r.items))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load audit logs."));
  }, [canView]);

  const handleVerify = async () => {
    setVerifyMsg("");
    try {
      const res = await apiFetch<{ valid: boolean; checked: number; reason: string | null }>("/audit-logs/verify");
      setVerifyMsg(
        res.valid
          ? `Chain integrity verified across ${res.checked} entries.`
          : `Integrity check FAILED: ${res.reason}`
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Integrity verification failed.");
    }
  };

  if (!canView) {
    return (
      <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Audit Log"]} title="Audit Log">
        <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{t.permissionDenied}</span></div>
      </PortalShell>
    );
  }

  return (
    <PortalShell
      user={user}
      onLogout={onLogout}
      breadcrumbs={["Home", "Audit Log"]}
      title="Append-Only Audit Log"
      headerAction={
        user.role === "Admin" && (
          <button type="button" className="btn btn-primary" onClick={handleVerify}>
            <ShieldCheck size={16} />
            Verify SHA-256 Chain
          </button>
        )
      }
    >
      {verifyMsg && (
        <div className="alert-box"><Check size={16} /><span>{verifyMsg}</span></div>
      )}
      {error && (
        <div className="alert-box alert-error"><AlertTriangle size={16} /><span>{error}</span></div>
      )}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp (UTC)</th>
              <th>Actor ID</th>
              <th>Action</th>
              <th>Entity</th>
              <th>Entry SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 ? (
              <tr><td colSpan={6} className="empty-state">No audit events recorded.</td></tr>
            ) : (
              items.map((row) => (
                <tr key={row.id}>
                  <td>{row.id}</td>
                  <td className="mono">{row.timestamp}</td>
                  <td>{row.actor_user_id ?? "system"}</td>
                  <td className="mono">{row.action}</td>
                  <td>{row.entity_type}{row.entity_id ? `:${row.entity_id}` : ""}</td>
                  <td className="mono">{row.entry_hash.slice(0, 16)}…</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PortalShell>
  );
}
