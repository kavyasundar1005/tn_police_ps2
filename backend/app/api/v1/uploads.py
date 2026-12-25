import json

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.security import ROLE_ADMIN, ROLE_ANALYST, get_current_user, require_roles
from app.db.models.auth import User
from app.db.models.ingestion import IngestionBatch, IngestionRejectedRow
from app.db.session import get_db
from app.schemas.phase1 import ColumnMappingRequest, UploadPreviewResponse
from app.services.extraction.pipeline import run_extraction_for_complaint
from app.services.ingestion import (
    ingest_batch_rows,
    read_tabular_rows,
    suggest_column_mapping,
    validate_and_save_upload,
)

router = APIRouter(prefix="/uploads", tags=["uploads"])


@router.post("/preview", response_model=UploadPreviewResponse, status_code=status.HTTP_201_CREATED)
async def preview_upload(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_ANALYST])),
):
    content = await file.read()
    file_type, sha256, stored_path, size = validate_and_save_upload(file.filename or "", content)
    headers, rows = read_tabular_rows(stored_path, file_type)
    if not headers:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file contains no header row.",
        )

    batch = IngestionBatch(
        original_filename=file.filename or f"upload.{file_type}",
        file_type=file_type,
        file_size=size,
        sha256=sha256,
        stored_path=stored_path,
        total_rows=len(rows),
        status="uploaded",
        uploaded_by=current_user.id,
    )
    db.add(batch)
    db.flush()

    record_audit_event(
        db,
        action="ingestion.file_uploaded",
        entity_type="ingestion_batch",
        actor_user_id=current_user.id,
        entity_id=str(batch.id),
        details={
            "filename": batch.original_filename,
            "file_type": file_type,
            "file_size": size,
            "sha256": sha256,
        },
    )
    db.commit()

    return UploadPreviewResponse(
        batch_id=batch.id,
        original_filename=batch.original_filename,
        file_type=file_type,
        file_size=size,
        sha256=sha256,
        headers=headers,
        total_rows=len(rows),
        sample_rows=rows[:5],
        suggested_mapping=suggest_column_mapping(headers),
    )


@router.post("/{batch_id}/process")
def process_upload(
    batch_id: int,
    mapping: ColumnMappingRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_ANALYST])),
):
    batch = db.query(IngestionBatch).filter(IngestionBatch.id == batch_id).first()
    if batch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload batch not found.")

    result = ingest_batch_rows(db, batch, mapping.model_dump(), current_user.id)

    total_extractions = 0
    injection_flags = []
    llm_rejected = []
    llm_status = "Not run (Ollama disabled)"
    spacy_status = "Not run"

    for complaint in result["complaints"]:
        ext_res = run_extraction_for_complaint(db, complaint)
        total_extractions += ext_res["extractions_created"]
        llm_status = ext_res["llm_status"]
        spacy_status = ext_res["spacy_status"]
        llm_rejected.extend(
            [{"complaint_id": complaint.external_complaint_id, **r} for r in ext_res["llm_rejected"]]
        )
        injection_flags.extend(
            [{"complaint_id": complaint.external_complaint_id, **f} for f in ext_res["injection_flags"]]
        )

    batch.llm_extraction_status = llm_status
    batch.spacy_extraction_status = spacy_status
    record_audit_event(
        db,
        action="extraction.batch_completed",
        entity_type="ingestion_batch",
        actor_user_id=current_user.id,
        entity_id=str(batch.id),
        details={
            "extractions_created": total_extractions,
            "llm_status": llm_status,
            "spacy_status": spacy_status,
            "injection_flags_count": len(injection_flags),
            "llm_rejected_count": len(llm_rejected),
        },
    )
    db.commit()

    rejected_rows = (
        db.query(IngestionRejectedRow)
        .filter(IngestionRejectedRow.batch_id == batch.id)
        .order_by(IngestionRejectedRow.row_number.asc())
        .all()
    )

    return {
        "batch_id": batch.id,
        "status": batch.status,
        "total_rows": batch.total_rows,
        "accepted_rows": batch.accepted_rows,
        "rejected_rows": batch.rejected_rows,
        "extractions_created": total_extractions,
        "spacy_status": spacy_status,
        "llm_status": llm_status,
        "injection_flags": injection_flags,
        "llm_rejected": llm_rejected,
        "rejected_row_details": [
            {"row_number": r.row_number, "reason": r.reason, "raw_data": json.loads(r.raw_data_json)}
            for r in rejected_rows
        ],
    }


@router.get("")
def list_uploads(
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    total = db.query(IngestionBatch).count()
    items = (
        db.query(IngestionBatch)
        .order_by(IngestionBatch.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "items": [
            {
                "id": b.id,
                "original_filename": b.original_filename,
                "file_type": b.file_type,
                "file_size": b.file_size,
                "sha256": b.sha256,
                "total_rows": b.total_rows,
                "accepted_rows": b.accepted_rows,
                "rejected_rows": b.rejected_rows,
                "status": b.status,
                "llm_extraction_status": b.llm_extraction_status,
                "spacy_extraction_status": b.spacy_extraction_status,
                "created_at": b.created_at,
            }
            for b in items
        ],
    }


@router.get("/{batch_id}")
def get_upload(
    batch_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    batch = db.query(IngestionBatch).filter(IngestionBatch.id == batch_id).first()
    if batch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload batch not found.")
    rejected_rows = (
        db.query(IngestionRejectedRow)
        .filter(IngestionRejectedRow.batch_id == batch.id)
        .order_by(IngestionRejectedRow.row_number.asc())
        .all()
    )
    return {
        "id": batch.id,
        "original_filename": batch.original_filename,
        "file_type": batch.file_type,
        "file_size": batch.file_size,
        "sha256": batch.sha256,
        "column_mapping": json.loads(batch.column_mapping_json or "{}"),
        "total_rows": batch.total_rows,
        "accepted_rows": batch.accepted_rows,
        "rejected_rows": batch.rejected_rows,
        "status": batch.status,
        "llm_extraction_status": batch.llm_extraction_status,
        "spacy_extraction_status": batch.spacy_extraction_status,
        "created_at": batch.created_at,
        "rejected_row_details": [
            {"row_number": r.row_number, "reason": r.reason, "raw_data": json.loads(r.raw_data_json)}
            for r in rejected_rows
        ],
    }
