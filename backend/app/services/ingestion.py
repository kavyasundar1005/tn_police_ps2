import csv
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple
from uuid import uuid4

from fastapi import HTTPException, status
from openpyxl import load_workbook
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.config import get_settings
from app.db.models.ingestion import Complaint, IngestionBatch, IngestionRejectedRow

ALLOWED_EXTENSIONS = {".csv", ".xlsx"}

TARGET_FIELD_PATTERNS: Dict[str, List[str]] = {
    "external_complaint_id": [
        "acknowledgement",
        "ack no",
        "complaint id",
        "complaint_id",
        "ncrp id",
        "case id",
        "ref no",
        "reference",
    ],
    "crime_category": ["category", "crime type", "sub category", "offence", "fraud type"],
    "crime_additional_info": [
        "crime additional information",
        "additional information",
        "crime info",
        "complaint description",
        "description",
        "details",
        "narrative",
        "remarks",
    ],
    "reported_date": ["date", "reported", "incident date", "complaint date", "created"],
}

SUSPECT_KEYWORDS = (
    "suspect",
    "accused",
    "fraudster",
    "scammer",
    "beneficiary",
    "website",
    "url",
    "domain",
    "link",
    "upi",
    "account",
    "mobile",
    "phone",
    "email",
    "telegram",
    "whatsapp",
    "instagram",
    "facebook",
    "handle",
    "social",
    "wallet",
    "crypto",
    "payment",
)


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_and_save_upload(filename: str, content: bytes) -> Tuple[str, str, str, int]:
    """Validate file extension/size, store immutably, return (file_type, sha256, stored_path, size)."""
    settings = get_settings()
    safe_name = Path(filename or "").name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '{ext}'. Only .csv and .xlsx files are accepted.",
        )
    size = len(content)
    if size == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if size > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_MB} MB.",
        )

    sha256 = compute_sha256_bytes(content)
    upload_dir = Path(settings.UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)
    stored_filename = f"{sha256[:16]}_{uuid4().hex[:8]}{ext}"
    stored_path = upload_dir / stored_filename
    stored_path.write_bytes(content)
    return ext.lstrip("."), sha256, str(stored_path), size


def read_tabular_rows(file_path: str, file_type: str) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Read CSV or XLSX into (headers, list_of_row_dicts)."""
    path = Path(file_path)
    if not path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored upload file not found.",
        )

    if file_type == "csv":
        raw = path.read_bytes()
        text = None
        for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unable to decode CSV file encoding.",
            )
        reader = csv.DictReader(io.StringIO(text))
        headers = [str(h).strip() for h in (reader.fieldnames or []) if h is not None]
        rows: List[Dict[str, Any]] = []
        for row in reader:
            cleaned = {str(k).strip(): ("" if v is None else str(v)) for k, v in row.items() if k is not None}
            rows.append(cleaned)
        return headers, rows

    if file_type == "xlsx":
        wb = load_workbook(filename=str(path), read_only=True, data_only=True)
        try:
            ws = wb.active
            all_rows = list(ws.iter_rows(values_only=True))
        finally:
            wb.close()
        if not all_rows:
            return [], []
        headers = [str(h).strip() if h is not None else f"Column_{idx + 1}" for idx, h in enumerate(all_rows[0])]
        rows = []
        for r in all_rows[1:]:
            row_dict: Dict[str, Any] = {}
            for idx, header in enumerate(headers):
                val = r[idx] if idx < len(r) else None
                row_dict[header] = "" if val is None else str(val)
            rows.append(row_dict)
        return headers, rows

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"Unsupported file type: {file_type}",
    )


def suggest_column_mapping(headers: List[str]) -> Dict[str, Any]:
    """Suggest mappings for standard complaint fields and suspect details columns."""
    suggested: Dict[str, Any] = {
        "external_complaint_id": "",
        "crime_category": "",
        "crime_additional_info": "",
        "reported_date": "",
        "suspect_detail_columns": [],
    }
    used: set[str] = set()

    def _norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()

    norm_headers = [(h, _norm(h)) for h in headers]

    for target, patterns in TARGET_FIELD_PATTERNS.items():
        for header, nh in norm_headers:
            if header in used:
                continue
            if any(p in nh for p in patterns):
                suggested[target] = header
                used.add(header)
                break

    suspect_cols: List[str] = []
    for header, nh in norm_headers:
        if header in used:
            continue
        if any(kw in nh for kw in SUSPECT_KEYWORDS):
            suspect_cols.append(header)
    suggested["suspect_detail_columns"] = suspect_cols
    return suggested


def ingest_batch_rows(
    db: Session,
    batch: IngestionBatch,
    mapping: Dict[str, Any],
    actor_user_id: int,
) -> Dict[str, Any]:
    """Apply confirmed column mapping to a batch, persisting valid complaints and rejected rows."""
    headers, rows = read_tabular_rows(batch.stored_path, batch.file_type)
    id_col = str(mapping.get("external_complaint_id") or "").strip()
    cat_col = str(mapping.get("crime_category") or "").strip()
    info_col = str(mapping.get("crime_additional_info") or "").strip()
    date_col = str(mapping.get("reported_date") or "").strip()
    suspect_cols = [c for c in mapping.get("suspect_detail_columns", []) if c in headers]

    if not id_col or id_col not in headers:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Column mapping must select a valid Complaint ID column.",
        )

    # Clear prior rows if re-processing a batch that has not been processed yet
    if batch.status == "processed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Batch has already been processed.",
        )

    accepted_complaints: List[Complaint] = []
    rejected_count = 0

    for idx, row in enumerate(rows, start=2):  # Row 1 is header
        if not any(str(v).strip() for v in row.values()):
            rejected_count += 1
            db.add(
                IngestionRejectedRow(
                    batch_id=batch.id,
                    row_number=idx,
                    raw_data_json=json.dumps(row, default=str),
                    reason="Empty row",
                )
            )
            continue

        ext_id = str(row.get(id_col, "")).strip()
        if not ext_id:
            rejected_count += 1
            db.add(
                IngestionRejectedRow(
                    batch_id=batch.id,
                    row_number=idx,
                    raw_data_json=json.dumps(row, default=str),
                    reason=f"Missing required Complaint ID in column '{id_col}'",
                )
            )
            continue

        crime_info = str(row.get(info_col, "")).strip() if info_col and info_col in headers else ""
        suspect_details = {col: str(row.get(col, "")).strip() for col in suspect_cols if str(row.get(col, "")).strip()}

        complaint = Complaint(
            batch_id=batch.id,
            external_complaint_id=ext_id,
            crime_category=str(row.get(cat_col, "")).strip() if cat_col and cat_col in headers else "",
            crime_additional_info=crime_info,
            suspect_details_json=json.dumps(suspect_details, default=str),
            reported_date=str(row.get(date_col, "")).strip() if date_col and date_col in headers else "",
            raw_row_json=json.dumps(row, default=str),
        )
        db.add(complaint)
        accepted_complaints.append(complaint)

    db.flush()

    batch.column_mapping_json = json.dumps(mapping, default=str)
    batch.total_rows = len(rows)
    batch.accepted_rows = len(accepted_complaints)
    batch.rejected_rows = rejected_count
    batch.status = "processed"
    db.flush()

    record_audit_event(
        db,
        action="ingestion.batch_processed",
        entity_type="ingestion_batch",
        actor_user_id=actor_user_id,
        entity_id=str(batch.id),
        details={
            "filename": batch.original_filename,
            "sha256": batch.sha256,
            "total_rows": batch.total_rows,
            "accepted_rows": batch.accepted_rows,
            "rejected_rows": batch.rejected_rows,
        },
    )
    return {
        "batch_id": batch.id,
        "total_rows": batch.total_rows,
        "accepted_rows": batch.accepted_rows,
        "rejected_rows": batch.rejected_rows,
        "complaints": accepted_complaints,
    }
