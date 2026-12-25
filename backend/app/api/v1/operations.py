import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.security import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_REVIEWER,
    ROLE_SIGNATORY,
    get_current_user,
    require_roles,
)
from app.db.models.auth import User
from app.db.models.extraction import Indicator, IndicatorExtraction
from app.db.models.intelligence import (
    BlacklistMatch,
    BlacklistSource,
    Capture,
    Classification,
    CorrelationMatch,
    Domain,
    DomainIntelSnapshot,
    EvidenceItem,
    ExportLog,
    FraudCategory,
    InfraEdge,
    Notice,
    NoticeTemplate,
    Review,
    ReviewHistory,
    RiskScore,
    RuleDefinition,
)
from app.db.models.monitoring import MonitorAlert, MonitorSchedule
from app.db.models.payment import BsaCertificate, PaymentAssessment
from app.db.session import get_db
from app.services.blacklist.service import check_domain_against_blacklists
from app.services.capture.ssrf_guard import SSRFBlockedError, validate_url_for_fetch
from app.services.correlation.similarity import run_correlation_for_indicator
from app.services.evidence.service import generate_bsa63_draft_certificate, verify_evidence_integrity
from app.services.scoring.engine import score_and_persist_domain

router = APIRouter(tags=["operations"])


def _escape_csv_formula(value: Any) -> str:
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


class ReviewSubmitRequest(BaseModel):
    decision: str = Field(..., pattern="^(accept|reject|modify|requires_further_exam|benign_false_positive)$")
    officer_website_type: str = ""
    officer_fraud_type: str = ""
    action_recommended: str = Field("Verify", pattern="^(Monitor|Verify|Block|Notice|Other)$")
    remarks: str = ""
    flag_confirmations: Dict[str, str] = Field(default_factory=dict)


class NoticeDraftRequest(BaseModel):
    unlawful_act: str = Field(..., min_length=5)
    target_url_or_handle: str = Field(..., min_length=3)
    signatory_name: str = ""
    signatory_rank: str = "DIG (To be completed)"


class RuleUpdateRequest(BaseModel):
    weight: float = Field(..., ge=0, le=100)
    is_active: bool = True
    description: str = ""


class MonitorScheduleRequest(BaseModel):
    domain_id: int
    interval_minutes: int = Field(360, ge=15, le=10080)


@router.post("/capture/validate-url")
def api_validate_url(url: str = Query(...), _user: User = Depends(get_current_user)):
    try:
        norm, host, ips = validate_url_for_fetch(url)
        return {"allowed": True, "normalized_url": norm, "hostname": host, "validated_ips": ips}
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/domains/{domain_id}/check-blacklist")
def api_check_blacklist(
    domain_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_ANALYST, ROLE_REVIEWER])),
):
    dom = db.query(Domain).filter(Domain.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="Domain not found.")
    res = check_domain_against_blacklists(db, dom)
    record_audit_event(
        db,
        action="blacklist.checked",
        entity_type="domain",
        actor_user_id=current_user.id,
        entity_id=str(dom.id),
        details={"domain": dom.domain_name, "result": res["result"]},
    )
    db.commit()
    return res


@router.post("/domains/{domain_id}/correlate")
def api_correlate_domain(
    domain_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles([ROLE_ADMIN, ROLE_ANALYST, ROLE_REVIEWER])),
):
    dom = db.query(Domain).filter(Domain.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="Domain not found.")
    ind = (
        db.query(Indicator)
        .filter(Indicator.indicator_type == "domain", Indicator.normalized_value == dom.domain_name)
        .first()
    )
    if not ind:
        return {"matches": []}
    matches = run_correlation_for_indicator(db, ind)
    db.commit()
    return {"matches": matches}


@router.post("/domains/{domain_id}/score")
def api_score_domain(
    domain_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_ANALYST, ROLE_REVIEWER])),
):
    dom = db.query(Domain).filter(Domain.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="Domain not found.")
    bl = (
        db.query(BlacklistMatch)
        .filter(BlacklistMatch.domain_id == dom.id)
        .order_by(BlacklistMatch.id.desc())
        .first()
    )
    confirmed_bl = bool(bl and bl.result == "Confirmed Blacklisted")
    comp_cnt = (
        db.query(func.count(func.distinct(IndicatorExtraction.complaint_id)))
        .join(Indicator, IndicatorExtraction.indicator_id == Indicator.id)
        .filter(Indicator.normalized_value == dom.domain_name)
        .scalar()
        or 0
    )
    obs = {
        "blacklist": {"confirmed": confirmed_bl},
        "intelligence": {"complaint_count": comp_cnt},
    }
    checks = {
        "blacklist": bl is not None,
        "extraction": True,
        "capture": False,
        "payment": False,
        "domain_intel": False,
        "correlation": False,
        "infra_correlation": False,
    }
    row = score_and_persist_domain(db, dom, obs, checks, confirmed_blacklist=confirmed_bl)
    record_audit_event(
        db,
        action="scoring.computed",
        entity_type="domain",
        actor_user_id=current_user.id,
        entity_id=str(dom.id),
        details={"weighted_score": row.weighted_score, "risk_level": row.risk_level},
    )
    db.commit()
    return {
        "domain_id": dom.id,
        "applicable_count": row.applicable_count,
        "triggered_count": row.triggered_count,
        "red_flag_pct": row.red_flag_pct,
        "weighted_score": row.weighted_score,
        "payment_risk_pct": row.payment_risk_pct,
        "risk_level": row.risk_level,
        "insufficient_data": row.insufficient_data,
        "blacklist_floor_applied": row.blacklist_floor_applied,
        "rule_results": json.loads(row.rule_results_json),
    }


@router.post("/domains/{domain_id}/evidence/verify-all")
def api_verify_evidence(
    domain_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items = db.query(EvidenceItem).filter(EvidenceItem.domain_id == domain_id).all()
    results = [verify_evidence_integrity(db, i.id, current_user.id) for i in items]
    db.commit()
    return {"checked": len(results), "results": results}


@router.post("/domains/{domain_id}/bsa63-certificate")
def api_generate_bsa63(
    domain_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_REVIEWER, ROLE_SIGNATORY])),
):
    dom = db.query(Domain).filter(Domain.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="Domain not found.")
    cert = generate_bsa63_draft_certificate(db, dom, current_user.id)
    record_audit_event(
        db,
        action="evidence.bsa63_draft_created",
        entity_type="bsa_certificate",
        actor_user_id=current_user.id,
        entity_id=str(cert.id),
        details={"domain": dom.domain_name},
    )
    db.commit()
    return {
        "id": cert.id,
        "status": cert.status,
        "draft_text": cert.draft_text,
        "manifest": json.loads(cert.hashes_manifest_json),
    }


@router.get("/domains/{domain_id}/full-record")
def api_full_record(
    domain_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    dom = db.query(Domain).filter(Domain.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="Domain not found.")
    score = db.query(RiskScore).filter(RiskScore.domain_id == dom.id).order_by(RiskScore.id.desc()).first()
    review = db.query(Review).filter(Review.domain_id == dom.id).first()
    bl_matches = db.query(BlacklistMatch).filter(BlacklistMatch.domain_id == dom.id).order_by(BlacklistMatch.id.desc()).all()
    captures = db.query(Capture).filter(Capture.domain_id == dom.id).order_by(Capture.id.desc()).all()
    intel = db.query(DomainIntelSnapshot).filter(DomainIntelSnapshot.domain_id == dom.id).order_by(DomainIntelSnapshot.id.desc()).first()
    payment = db.query(PaymentAssessment).filter(PaymentAssessment.domain_id == dom.id).order_by(PaymentAssessment.id.desc()).first()
    evidence = db.query(EvidenceItem).filter(EvidenceItem.domain_id == dom.id).all()
    certs = db.query(BsaCertificate).filter(BsaCertificate.domain_id == dom.id).order_by(BsaCertificate.id.desc()).all()
    ai_cls = db.query(Classification).filter(Classification.domain_id == dom.id, Classification.source == "ai").order_by(Classification.id.desc()).first()

    return {
        "domain_id": dom.id,
        "domain_name": dom.domain_name,
        "primary_status": dom.primary_status,
        "risk_score": (
            {
                "applicable_count": score.applicable_count,
                "triggered_count": score.triggered_count,
                "red_flag_pct": score.red_flag_pct,
                "weighted_score": score.weighted_score,
                "payment_risk_pct": score.payment_risk_pct,
                "risk_level": score.risk_level,
                "insufficient_data": score.insufficient_data,
                "blacklist_floor_applied": score.blacklist_floor_applied,
                "rule_results": json.loads(score.rule_results_json),
            }
            if score
            else None
        ),
        "review": (
            {
                "decision": review.decision,
                "officer_website_type": review.officer_website_type,
                "officer_fraud_type": review.officer_fraud_type,
                "action_recommended": review.action_recommended,
                "remarks": review.remarks,
                "updated_at": review.updated_at,
            }
            if review
            else None
        ),
        "blacklist_matches": [
            {"result": m.result, "details": json.loads(m.details_json), "checked_at": m.checked_at}
            for m in bl_matches
        ],
        "captures": [
            {
                "id": c.id,
                "profile": c.profile,
                "submitted_url": c.submitted_url,
                "final_url": c.final_url,
                "capture_status": c.capture_status,
                "page_title": c.page_title,
                "sha256": c.sha256,
            }
            for c in captures
        ],
        "domain_intel": (
            {
                "live_check_status": intel.live_check_status,
                "registrar": intel.registrar,
                "hosting_provider": intel.hosting_provider,
                "asn": intel.asn,
                "is_cdn_proxy": intel.is_cdn_proxy,
            }
            if intel
            else None
        ),
        "payment_assessment": (
            {
                "gateway_identified": payment.gateway_identified,
                "unauthorised_gateway": payment.unauthorised_gateway,
                "flag_count": payment.flag_count,
                "payment_risk_pct": payment.payment_risk_pct,
                "verification_status": payment.verification_status,
            }
            if payment
            else None
        ),
        "ai_classification": (
            {
                "website_type_code": ai_cls.website_type_code,
                "fraud_type_code": ai_cls.fraud_type_code,
                "model_confidence": ai_cls.model_confidence,
                "model_name": ai_cls.model_name,
            }
            if ai_cls
            else None
        ),
        "evidence": [
            {
                "id": e.id,
                "item_type": e.item_type,
                "sha256": e.sha256,
                "integrity_status": e.integrity_status,
                "captured_at": e.captured_at,
            }
            for e in evidence
        ],
        "bsa_certificates": [
            {"id": c.id, "status": c.status, "draft_text": c.draft_text}
            for c in certs
        ],
    }


@router.get("/reviews/queue")
def api_review_queue(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    domains = db.query(Domain).all()
    rows = []
    for d in domains:
        score = db.query(RiskScore).filter(RiskScore.domain_id == d.id).order_by(RiskScore.id.desc()).first()
        review = db.query(Review).filter(Review.domain_id == d.id).first()
        comp_cnt = (
            db.query(func.count(func.distinct(IndicatorExtraction.complaint_id)))
            .join(Indicator, IndicatorExtraction.indicator_id == Indicator.id)
            .filter(Indicator.normalized_value == d.domain_name)
            .scalar()
            or 0
        )
        rows.append(
            {
                "domain_id": d.id,
                "domain_name": d.domain_name,
                "primary_status": d.primary_status,
                "complaint_count": comp_cnt,
                "weighted_score": score.weighted_score if score else None,
                "risk_level": score.risk_level if score else "Not checked",
                "insufficient_data": score.insufficient_data if score else True,
                "human_decision": review.decision if review else "Pending",
                "action_recommended": review.action_recommended if review else "Verify",
            }
        )
    level_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Not checked": 0, None: 0}
    rows.sort(key=lambda r: (level_rank.get(r["risk_level"], 0), r["complaint_count"]), reverse=True)
    return {"total": len(rows), "items": rows}


@router.post("/reviews/{domain_id}")
def api_submit_review(
    domain_id: int,
    payload: ReviewSubmitRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_REVIEWER, ROLE_SIGNATORY])),
):
    dom = db.query(Domain).filter(Domain.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="Domain not found.")
    review = db.query(Review).filter(Review.domain_id == dom.id).first()
    if not review:
        review = Review(domain_id=dom.id)
        db.add(review)
        db.flush()
    review.reviewer_id = current_user.id
    review.decision = payload.decision
    review.officer_website_type = payload.officer_website_type
    review.officer_fraud_type = payload.officer_fraud_type
    review.action_recommended = payload.action_recommended
    review.remarks = payload.remarks
    review.flag_confirmations_json = json.dumps(payload.flag_confirmations)
    review.updated_at = datetime.now(timezone.utc)
    db.flush()

    db.add(
        ReviewHistory(
            review_id=review.id,
            domain_id=dom.id,
            actor_user_id=current_user.id,
            snapshot_json=json.dumps(payload.model_dump()),
        )
    )
    record_audit_event(
        db,
        action="review.submitted",
        entity_type="review",
        actor_user_id=current_user.id,
        entity_id=str(review.id),
        details={"domain": dom.domain_name, "decision": payload.decision, "action": payload.action_recommended},
    )
    db.commit()
    return {"status": "saved", "review_id": review.id, "decision": review.decision}


@router.post("/notices/{domain_id}", status_code=status.HTTP_201_CREATED)
def api_create_draft_notice(
    domain_id: int,
    payload: NoticeDraftRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_SIGNATORY])),
):
    review = db.query(Review).filter(Review.domain_id == domain_id).first()
    if not review or review.decision not in ("accept", "modify"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Draft Section 79(3)(b) notices can only be generated for human-verified items (accepted or modified).",
        )
    tpl = db.query(NoticeTemplate).filter(NoticeTemplate.is_active.is_(True)).first()
    if not tpl:
        raise HTTPException(status_code=400, detail="No active notice template configured.")

    notice = Notice(
        domain_id=domain_id,
        review_id=review.id,
        template_id=tpl.id,
        template_version=tpl.version,
        unlawful_act=payload.unlawful_act,
        target_url_or_handle=payload.target_url_or_handle,
        signatory_name=payload.signatory_name,
        signatory_rank=payload.signatory_rank,
        status="draft",
        created_by=current_user.id,
    )
    db.add(notice)
    db.flush()
    record_audit_event(
        db,
        action="notice.draft_created",
        entity_type="notice",
        actor_user_id=current_user.id,
        entity_id=str(notice.id),
        details={"domain_id": domain_id, "for_legal_review": True, "auto_sent": False},
    )
    db.commit()
    return {"id": notice.id, "status": "draft", "for_legal_review": True, "target": notice.target_url_or_handle}


@router.get("/notices")
def api_list_notices(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    items = db.query(Notice).order_by(Notice.created_at.desc()).all()
    return {
        "items": [
            {
                "id": n.id,
                "domain_id": n.domain_id,
                "target_url_or_handle": n.target_url_or_handle,
                "unlawful_act": n.unlawful_act,
                "signatory_rank": n.signatory_rank,
                "status": n.status,
                "for_legal_review": True,
                "created_at": n.created_at,
            }
            for n in items
        ]
    }


@router.get("/graph")
def api_graph(
    include_shared_cdn: bool = Query(False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(InfraEdge)
    if not include_shared_cdn:
        q = q.filter(InfraEdge.excluded_shared_cdn.is_(False))
    edges = q.all()
    nodes: Dict[str, Dict[str, str]] = {}
    edge_list: List[Dict[str, Any]] = []
    for e in edges:
        sk = f"{e.source_node_type}:{e.source_node_id}"
        tk = f"{e.target_node_type}:{e.target_node_id}"
        nodes[sk] = {"id": sk, "type": e.source_node_type, "label": e.source_node_id}
        nodes[tk] = {"id": tk, "type": e.target_node_type, "label": e.target_node_id}
        edge_list.append(
            {
                "id": e.id,
                "source": sk,
                "target": tk,
                "edge_type": e.edge_type,
                "edge_date": e.edge_date.isoformat(),
                "excluded_shared_cdn": e.excluded_shared_cdn,
            }
        )
    return {"nodes": list(nodes.values()), "edges": edge_list}


@router.get("/monitoring/schedules")
def api_list_schedules(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    rows = db.query(MonitorSchedule).all()
    return {
        "items": [
            {
                "id": s.id,
                "domain_id": s.domain_id,
                "interval_minutes": s.interval_minutes,
                "is_active": s.is_active,
                "last_run_at": s.last_run_at,
            }
            for s in rows
        ]
    }


@router.post("/monitoring/schedules", status_code=status.HTTP_201_CREATED)
def api_create_schedule(
    payload: MonitorScheduleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([ROLE_ADMIN, ROLE_ANALYST, ROLE_REVIEWER])),
):
    s = MonitorSchedule(
        domain_id=payload.domain_id,
        interval_minutes=payload.interval_minutes,
        is_active=True,
        created_by=current_user.id,
    )
    db.add(s)
    db.commit()
    return {"id": s.id, "domain_id": s.domain_id, "interval_minutes": s.interval_minutes}


@router.get("/monitoring/alerts")
def api_list_alerts(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    rows = db.query(MonitorAlert).order_by(MonitorAlert.created_at.desc()).all()
    return {
        "items": [
            {
                "id": a.id,
                "domain_id": a.domain_id,
                "change_type": a.change_type,
                "before": json.loads(a.before_json or "{}"),
                "after": json.loads(a.after_json or "{}"),
                "created_at": a.created_at,
            }
            for a in rows
        ]
    }


@router.get("/exports/consolidated.csv")
def api_export_csv(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Domain",
            "Primary Status",
            "Complaint IDs",
            "Blacklist Status",
            "Risk Level",
            "Red-Flag %",
            "Weighted Score",
            "Insufficient Data",
            "Human Verification",
            "Action Recommended",
            "Reviewer Remarks",
        ]
    )
    domains = db.query(Domain).order_by(Domain.domain_name.asc()).all()
    for d in domains:
        score = db.query(RiskScore).filter(RiskScore.domain_id == d.id).order_by(RiskScore.id.desc()).first()
        review = db.query(Review).filter(Review.domain_id == d.id).first()
        bl = db.query(BlacklistMatch).filter(BlacklistMatch.domain_id == d.id).order_by(BlacklistMatch.id.desc()).first()
        bl_status = "Yes" if (bl and bl.result == "Confirmed Blacklisted") else ("No" if (bl and bl.result == "Not Found") else "Unknown")
        comp_ids = [
            r[0]
            for r in db.query(func.distinct(IndicatorExtraction.complaint_id))
            .join(Indicator, IndicatorExtraction.indicator_id == Indicator.id)
            .filter(Indicator.normalized_value == d.domain_name)
            .all()
        ]
        writer.writerow(
            [
                _escape_csv_formula(d.domain_name),
                _escape_csv_formula(d.primary_status),
                _escape_csv_formula(",".join(str(x) for x in comp_ids)),
                _escape_csv_formula(bl_status),
                _escape_csv_formula(score.risk_level if score else "Not checked"),
                _escape_csv_formula(score.red_flag_pct if score else ""),
                _escape_csv_formula(score.weighted_score if score else ""),
                _escape_csv_formula(score.insufficient_data if score else True),
                _escape_csv_formula(review.decision if review else "Pending"),
                _escape_csv_formula(review.action_recommended if review else "Verify"),
                _escape_csv_formula(review.remarks if review else ""),
            ]
        )

    db.add(ExportLog(user_id=current_user.id, export_format="csv", row_count=len(domains)))
    db.commit()
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="consolidated_records.csv"'},
    )


@router.get("/admin/rules")
def api_list_rules(db: Session = Depends(get_db), _user: User = Depends(require_roles([ROLE_ADMIN, ROLE_REVIEWER]))):
    rules = db.query(RuleDefinition).order_by(RuleDefinition.group_name.asc(), RuleDefinition.rule_code.asc()).all()
    return {
        "items": [
            {
                "id": r.id,
                "rule_code": r.rule_code,
                "group_name": r.group_name,
                "name": r.name,
                "description": r.description,
                "weight": r.weight,
                "required_check": r.required_check,
                "is_active": r.is_active,
                "version": r.version,
            }
            for r in rules
        ]
    }


@router.put("/admin/rules/{rule_id}")
def api_update_rule(
    rule_id: int,
    payload: RuleUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles([ROLE_ADMIN])),
):
    r = db.query(RuleDefinition).filter(RuleDefinition.id == rule_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Rule not found.")
    r.weight = payload.weight
    r.is_active = payload.is_active
    if payload.description:
        r.description = payload.description
    r.version += 1
    r.updated_by = admin.id
    r.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="admin.rule_updated",
        entity_type="rule_definition",
        actor_user_id=admin.id,
        entity_id=str(r.id),
        details={"rule_code": r.rule_code, "weight": r.weight, "version": r.version},
    )
    db.commit()
    return {"id": r.id, "rule_code": r.rule_code, "weight": r.weight, "version": r.version, "is_active": r.is_active}


@router.get("/admin/categories")
def api_list_categories(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    cats = db.query(FraudCategory).order_by(FraudCategory.category_type.asc(), FraudCategory.label.asc()).all()
    return {
        "items": [
            {"id": c.id, "category_type": c.category_type, "code": c.code, "label": c.label, "version": c.version}
            for c in cats
        ]
    }


@router.get("/admin/blacklist-sources")
def api_list_blacklist_sources(db: Session = Depends(get_db), _user: User = Depends(require_roles([ROLE_ADMIN, ROLE_REVIEWER]))):
    srcs = db.query(BlacklistSource).all()
    return {
        "items": [
            {
                "id": s.id,
                "name": s.name,
                "source_type": s.source_type,
                "reliability": s.reliability,
                "data_date": s.data_date,
                "is_active": s.is_active,
                "version": s.version,
            }
            for s in srcs
        ]
    }
