import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.audit import verify_audit_chain
from app.core.security import (
    ROLE_ADMIN,
    ROLE_REVIEWER,
    ROLE_SIGNATORY,
    get_current_user,
    require_roles,
)
from app.db.models.auth import AuditLog, User
from app.db.models.extraction import Indicator, IndicatorExtraction
from app.db.models.ingestion import Complaint, IngestionBatch
from app.db.models.intelligence import Domain, DomainStatus
from app.db.session import get_db

router = APIRouter(tags=["intelligence"])


@router.get("/dashboard/summary")
def dashboard_summary(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    total_batches = db.query(IngestionBatch).count()
    total_complaints = db.query(Complaint).count()
    total_indicators = db.query(Indicator).count()
    total_domains = db.query(Domain).count()

    type_counts_rows = (
        db.query(Indicator.indicator_type, func.count(Indicator.id))
        .group_by(Indicator.indicator_type)
        .all()
    )
    indicator_breakdown = {t: c for t, c in type_counts_rows}

    recent_batches = (
        db.query(IngestionBatch)
        .order_by(IngestionBatch.created_at.desc())
        .limit(5)
        .all()
    )

    return {
        "total_batches": total_batches,
        "total_complaints": total_complaints,
        "total_indicators": total_indicators,
        "total_domains": total_domains,
        "pending_review": total_domains,  # Phase 4 introduces human review status updates
        "critical_or_high": None,  # Phase 3 scoring engine computes risk levels
        "active_alerts": None,  # Phase 5 monitoring computes alerts
        "indicator_breakdown": indicator_breakdown,
        "recent_batches": [
            {
                "id": b.id,
                "original_filename": b.original_filename,
                "total_rows": b.total_rows,
                "accepted_rows": b.accepted_rows,
                "rejected_rows": b.rejected_rows,
                "status": b.status,
                "created_at": b.created_at,
            }
            for b in recent_batches
        ],
    }


@router.get("/complaints")
def list_complaints(
    q: str = Query("", max_length=200),
    batch_id: Optional[int] = Query(None),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = db.query(Complaint)
    if batch_id is not None:
        query = query.filter(Complaint.batch_id == batch_id)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            (Complaint.external_complaint_id.ilike(like))
            | (Complaint.crime_category.ilike(like))
            | (Complaint.crime_additional_info.ilike(like))
        )
    total = query.count()
    items = (
        query.order_by(Complaint.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    out = []
    for c in items:
        ind_count = (
            db.query(func.count(func.distinct(IndicatorExtraction.indicator_id)))
            .filter(IndicatorExtraction.complaint_id == c.id)
            .scalar()
            or 0
        )
        out.append(
            {
                "id": c.id,
                "batch_id": c.batch_id,
                "external_complaint_id": c.external_complaint_id,
                "crime_category": c.crime_category,
                "reported_date": c.reported_date,
                "crime_additional_info_preview": (c.crime_additional_info or "")[:180],
                "indicator_count": ind_count,
                "created_at": c.created_at,
            }
        )
    return {"total": total, "items": out}


@router.get("/complaints/{complaint_id}")
def get_complaint(
    complaint_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    c = db.query(Complaint).filter(Complaint.id == complaint_id).first()
    if c is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found.")
    extractions = (
        db.query(IndicatorExtraction, Indicator)
        .join(Indicator, IndicatorExtraction.indicator_id == Indicator.id)
        .filter(IndicatorExtraction.complaint_id == c.id)
        .all()
    )
    return {
        "id": c.id,
        "batch_id": c.batch_id,
        "external_complaint_id": c.external_complaint_id,
        "crime_category": c.crime_category,
        "reported_date": c.reported_date,
        "crime_additional_info": c.crime_additional_info,
        "suspect_details": json.loads(c.suspect_details_json or "{}"),
        "raw_row": json.loads(c.raw_row_json or "{}"),
        "created_at": c.created_at,
        "extractions": [
            {
                "id": ext.id,
                "indicator_id": ind.id,
                "indicator_type": ind.indicator_type,
                "platform": ind.platform,
                "display_value": ind.display_value,
                "normalized_value": ind.normalized_value,
                "source_field": ext.source_field,
                "raw_excerpt": ext.raw_excerpt,
                "method": ext.method,
                "verified_in_source": ext.verified_in_source,
                "defanged_restored": ext.defanged_restored,
            }
            for ext, ind in extractions
        ],
    }


@router.get("/indicators")
def list_indicators(
    q: str = Query("", max_length=200),
    indicator_type: str = Query("", max_length=32),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = db.query(Indicator)
    if indicator_type.strip():
        query = query.filter(Indicator.indicator_type == indicator_type.strip().lower())
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            (Indicator.display_value.ilike(like))
            | (Indicator.normalized_value.ilike(like))
            | (Indicator.platform.ilike(like))
        )
    total = query.count()
    items = (
        query.order_by(Indicator.last_seen_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    out = []
    for ind in items:
        comp_count = (
            db.query(func.count(func.distinct(IndicatorExtraction.complaint_id)))
            .filter(IndicatorExtraction.indicator_id == ind.id)
            .scalar()
            or 0
        )
        methods = [
            m[0]
            for m in db.query(func.distinct(IndicatorExtraction.method))
            .filter(IndicatorExtraction.indicator_id == ind.id)
            .all()
        ]
        out.append(
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "platform": ind.platform,
                "normalized_value": ind.normalized_value,
                "display_value": ind.display_value,
                "complaint_count": comp_count,
                "methods": methods,
                "first_seen_at": ind.first_seen_at,
                "last_seen_at": ind.last_seen_at,
            }
        )
    return {"total": total, "items": out}


@router.get("/domains")
def list_domains(
    q: str = Query("", max_length=200),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = db.query(Domain)
    if q.strip():
        query = query.filter(Domain.domain_name.ilike(f"%{q.strip()}%"))
    total = query.count()
    items = query.order_by(Domain.last_seen_at.desc()).offset(offset).limit(limit).all()
    out = []
    for d in items:
        comp_count = (
            db.query(func.count(func.distinct(IndicatorExtraction.complaint_id)))
            .join(Indicator, IndicatorExtraction.indicator_id == Indicator.id)
            .filter(
                (Indicator.normalized_value == d.domain_name)
                | (Indicator.normalized_value.like(f"%//{d.domain_name}%"))
            )
            .scalar()
            or 0
        )
        out.append(
            {
                "id": d.id,
                "domain_name": d.domain_name,
                "punycode_name": d.punycode_name,
                "primary_status": d.primary_status,
                "is_social_profile": d.is_social_profile,
                "complaint_count": comp_count,
                "risk_level": "Not checked",
                "blacklist_status": "Unknown",
                "human_verification": "Pending",
                "first_seen_at": d.first_seen_at,
                "last_seen_at": d.last_seen_at,
            }
        )
    return {"total": total, "items": out}


@router.get("/domains/{domain_id}")
def get_domain_record(
    domain_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    d = db.query(Domain).filter(Domain.id == domain_id).first()
    if d is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Domain not found.")

    statuses = (
        db.query(DomainStatus)
        .filter(DomainStatus.domain_id == d.id, DomainStatus.active.is_(True))
        .all()
    )
    linked_rows = (
        db.query(Complaint, Indicator, IndicatorExtraction)
        .join(IndicatorExtraction, IndicatorExtraction.complaint_id == Complaint.id)
        .join(Indicator, IndicatorExtraction.indicator_id == Indicator.id)
        .filter(
            (Indicator.normalized_value == d.domain_name)
            | (Indicator.normalized_value.like(f"%//{d.domain_name}%"))
        )
        .all()
    )
    seen_complaints: dict[int, dict] = {}
    linked_indicators: dict[int, dict] = {}
    for comp, ind, ext in linked_rows:
        if comp.id not in seen_complaints:
            seen_complaints[comp.id] = {
                "id": comp.id,
                "external_complaint_id": comp.external_complaint_id,
                "crime_category": comp.crime_category,
                "reported_date": comp.reported_date,
                "source_field": ext.source_field,
                "raw_excerpt": ext.raw_excerpt,
            }
        if ind.id not in linked_indicators:
            linked_indicators[ind.id] = {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "display_value": ind.display_value,
                "platform": ind.platform,
                "method": ext.method,
                "defanged_restored": ext.defanged_restored,
            }

    return {
        "id": d.id,
        "domain_name": d.domain_name,
        "punycode_name": d.punycode_name,
        "primary_status": d.primary_status,
        "all_statuses": [s.status for s in statuses],
        "is_social_profile": d.is_social_profile,
        "first_seen_at": d.first_seen_at,
        "last_seen_at": d.last_seen_at,
        "blacklist_status": "Unknown",
        "blacklist_detail": "Not checked (Phase 2)",
        "domain_age_days": None,
        "hosting_ip": "Unknown",
        "risk_level": "Not checked",
        "weighted_score": None,
        "red_flag_pct": None,
        "ai_website_type": "Unknown",
        "ai_fraud_type": "Unknown",
        "human_verification": "Pending",
        "action_recommended": "Verify",
        "linked_complaints": list(seen_complaints.values()),
        "linked_indicators": list(linked_indicators.values()),
        "phase_status": {
            "capture": "Not run (scheduled for Phase 2)",
            "domain": "Not checked (scheduled for Phase 3)",
            "payment": "Not checked (scheduled for Phase 3)",
            "risk": "Not checked (scheduled for Phase 3)",
            "evidence": "None captured yet (scheduled for Phase 2)",
        },
    }


@router.get("/audit-logs")
def list_audit_logs(
    action: str = Query("", max_length=128),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles([ROLE_ADMIN, ROLE_REVIEWER, ROLE_SIGNATORY])),
):
    query = db.query(AuditLog)
    if action.strip():
        query = query.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    total = query.count()
    rows = query.order_by(AuditLog.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": r.id,
                "timestamp": r.timestamp,
                "actor_user_id": r.actor_user_id,
                "action": r.action,
                "entity_type": r.entity_type,
                "entity_id": r.entity_id,
                "details": json.loads(r.details_json or "{}"),
                "ip_address": r.ip_address,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
            }
            for r in rows
        ],
    }


@router.get("/audit-logs/verify")
def verify_audit_integrity(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles([ROLE_ADMIN])),
):
    return verify_audit_chain(db)
