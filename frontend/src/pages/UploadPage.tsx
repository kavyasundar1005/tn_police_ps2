import React, { useState } from "react";
import { AlertTriangle, Check, Upload } from "lucide-react";
import { apiFetch, AuthUser } from "../api/client";
import { PortalShell } from "../components/PortalShell";

interface PreviewResponse {
  batch_id: number;
  original_filename: string;
  file_type: string;
  file_size: number;
  sha256: string;
  headers: string[];
  total_rows: number;
  sample_rows: Record<string, string>[];
  suggested_mapping: {
    external_complaint_id: string;
    crime_category: string;
    crime_additional_info: string;
    reported_date: string;
    suspect_detail_columns: string[];
  };
}

interface ProcessResponse {
  batch_id: number;
  status: string;
  total_rows: number;
  accepted_rows: number;
  rejected_rows: number;
  extractions_created: number;
  spacy_status: string;
  llm_status: string;
  injection_flags: Array<{ complaint_id: string; field: string; match: string }>;
  llm_rejected: Array<{ complaint_id: string; value: string; reason: string }>;
  rejected_row_details: Array<{ row_number: number; reason: string }>;
}

export function UploadPage({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [mapping, setMapping] = useState<PreviewResponse["suggested_mapping"] | null>(null);
  const [result, setResult] = useState<ProcessResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  if (user.role !== "Admin" && user.role !== "Analyst") {
    return (
      <PortalShell user={user} onLogout={onLogout} breadcrumbs={["Home", "Upload"]} title="Upload NCRP File">
        <div className="alert-box alert-error">
          <AlertTriangle size={16} />
          <span>Permission denied. Only Admin and Analyst roles may upload complaint files.</span>
        </div>
      </PortalShell>
    );
  }

  const handlePreview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setError("");
    setResult(null);
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await apiFetch<PreviewResponse>("/uploads/preview", { method: "POST", body: fd });
      setPreview(res);
      setMapping(res.suggested_mapping);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload preview failed.");
    } finally {
      setLoading(false);
    }
  };

  const toggleSuspectCol = (col: string) => {
    if (!mapping) return;
    const exists = mapping.suspect_detail_columns.includes(col);
    setMapping({
      ...mapping,
      suspect_detail_columns: exists
        ? mapping.suspect_detail_columns.filter((c) => c !== col)
        : [...mapping.suspect_detail_columns, col],
    });
  };

  const handleProcess = async () => {
    if (!preview || !mapping) return;
    setError("");
    setLoading(true);
    try {
      const res = await apiFetch<ProcessResponse>(`/uploads/${preview.batch_id}/process`, {
        method: "POST",
        body: JSON.stringify(mapping),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Processing failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <PortalShell
      user={user}
      onLogout={onLogout}
      breadcrumbs={["Home", "Upload NCRP File"]}
      title="Upload NCRP Complaint File (CSV / XLSX)"
    >
      {error && (
        <div className="alert-box alert-error" role="alert">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      <section className="card">
        <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Step 1: Upload and Hash Original File</h2>
        <form onSubmit={handlePreview} style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
          <input
            type="file"
            accept=".csv,.xlsx"
            aria-label="Select NCRP CSV or XLSX file"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
          />
          <button type="submit" className="btn btn-primary" disabled={!file || loading}>
            <Upload size={16} />
            {loading ? "Uploading..." : "Upload & Preview Columns"}
          </button>
        </form>
        <p className="muted" style={{ fontSize: 13, marginBottom: 0 }}>
          Accepted types: .csv, .xlsx. The original file is stored immutably with its SHA-256 hash.
        </p>
      </section>

      {preview && mapping && (
        <section className="card card-gold-top">
          <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Step 2: Map Columns</h2>
          <p style={{ fontSize: 13 }}>
            File: <strong>{preview.original_filename}</strong> | Rows detected: <strong>{preview.total_rows}</strong> |
            SHA-256: <span className="mono">{preview.sha256}</span>
          </p>

          <div className="two-col-grid">
            <div className="form-field">
              <label htmlFor="map-id">Complaint / Acknowledgement ID (required)</label>
              <select
                id="map-id"
                value={mapping.external_complaint_id}
                onChange={(e) => setMapping({ ...mapping, external_complaint_id: e.target.value })}
              >
                <option value="">-- Select column --</option>
                {preview.headers.map((h) => <option key={h} value={h}>{h}</option>)}
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="map-cat">Crime Category</label>
              <select
                id="map-cat"
                value={mapping.crime_category}
                onChange={(e) => setMapping({ ...mapping, crime_category: e.target.value })}
              >
                <option value="">-- None --</option>
                {preview.headers.map((h) => <option key={h} value={h}>{h}</option>)}
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="map-info">Crime Additional Information</label>
              <select
                id="map-info"
                value={mapping.crime_additional_info}
                onChange={(e) => setMapping({ ...mapping, crime_additional_info: e.target.value })}
              >
                <option value="">-- None --</option>
                {preview.headers.map((h) => <option key={h} value={h}>{h}</option>)}
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="map-date">Reported Date</label>
              <select
                id="map-date"
                value={mapping.reported_date}
                onChange={(e) => setMapping({ ...mapping, reported_date: e.target.value })}
              >
                <option value="">-- None --</option>
                {preview.headers.map((h) => <option key={h} value={h}>{h}</option>)}
              </select>
            </div>
          </div>

          <div className="form-field">
            <label>Suspect Details Columns (all selected fields will be parsed for indicators)</label>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
              {preview.headers.map((h) => (
                <label key={h} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontWeight: 400, color: "#222222" }}>
                  <input
                    type="checkbox"
                    checked={mapping.suspect_detail_columns.includes(h)}
                    onChange={() => toggleSuspectCol(h)}
                  />
                  {h}
                </label>
              ))}
            </div>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            onClick={handleProcess}
            disabled={loading || !mapping.external_complaint_id || result !== null}
          >
            <Check size={16} />
            {loading ? "Processing..." : "Confirm Mapping & Run Extraction"}
          </button>
        </section>
      )}

      {result && (
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: 16, color: "#4E121A" }}>Step 3: Ingestion & Extraction Report</h2>
          <p>
            <span className="badge badge-completed"><Check size={13} /> Completed</span>{" "}
            Total: <strong>{result.total_rows}</strong> | Accepted: <strong>{result.accepted_rows}</strong> |
            Rejected: <strong>{result.rejected_rows}</strong> | Extractions created: <strong>{result.extractions_created}</strong>
          </p>
          <p className="muted" style={{ fontSize: 13 }}>
            Regex: Ran | spaCy NLP: {result.spacy_status} | Local Ollama LLM: {result.llm_status}
          </p>

          {result.injection_flags.length > 0 && (
            <div className="alert-box alert-warning">
              <AlertTriangle size={16} />
              <div>
                <strong>Instruction-like text flagged inside complaint data:</strong>{" "}
                {result.injection_flags.map((f, i) => (
                  <span key={i}>{f.complaint_id} ({f.field}: "{f.match}") </span>
                ))}
              </div>
            </div>
          )}

          {result.rejected_row_details.length > 0 && (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Row #</th>
                    <th>Rejection Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {result.rejected_row_details.map((r) => (
                    <tr key={r.row_number}>
                      <td>{r.row_number}</td>
                      <td>{r.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </PortalShell>
  );
}
