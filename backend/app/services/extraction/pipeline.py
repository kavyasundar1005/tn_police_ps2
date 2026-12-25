import json
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.db.models.extraction import Indicator, IndicatorExtraction
from app.db.models.ingestion import Complaint
from app.db.models.intelligence import Domain, DomainStatus
from app.services.extraction.ollama_client import extract_with_ollama
from app.services.extraction.regex_extractor import (
    ExtractedCandidate,
    detect_instruction_like_text,
    extract_with_regex,
)


def _check_spacy_available() -> str:
    try:
        import spacy  # noqa: F401
        return "Available (model loading deferred)"
    except ImportError:
        return "Not run (spaCy not installed)"


def _get_or_create_domain(db: Session, domain_name: str) -> Domain | None:
    clean = (domain_name or "").strip().lower().rstrip(".")
    if not clean or " " in clean or "." not in clean:
        return None
    dom = db.query(Domain).filter(Domain.domain_name == clean).first()
    if dom is not None:
        dom.last_seen_at = datetime.now(timezone.utc)
        return dom
    try:
        puny = clean.encode("idna").decode("ascii")
    except Exception:
        puny = clean
    dom = Domain(
        domain_name=clean,
        punycode_name=puny,
        primary_status="New",
        is_social_profile=any(
            h in clean for h in ("instagram.com", "facebook.com", "fb.com", "t.me", "telegram.me", "wa.me")
        ),
    )
    db.add(dom)
    db.flush()
    db.add(DomainStatus(domain_id=dom.id, status="New", source="extraction", active=True))
    return dom


def _upsert_indicator(db: Session, cand: ExtractedCandidate) -> Indicator:
    ind = (
        db.query(Indicator)
        .filter(
            Indicator.indicator_type == cand.indicator_type,
            Indicator.normalized_value == cand.normalized_value,
        )
        .first()
    )
    now = datetime.now(timezone.utc)
    if ind is None:
        ind = Indicator(
            indicator_type=cand.indicator_type,
            platform=cand.platform,
            normalized_value=cand.normalized_value,
            display_value=cand.display_value,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(ind)
        db.flush()
    else:
        ind.last_seen_at = now
        if not ind.platform and cand.platform:
            ind.platform = cand.platform

    if cand.indicator_type == "domain":
        _get_or_create_domain(db, cand.normalized_value)
    elif cand.indicator_type in ("url", "payment_link"):
        parsed = urlparse(cand.normalized_value)
        if parsed.hostname:
            _get_or_create_domain(db, parsed.hostname)

    return ind


def run_extraction_for_complaint(db: Session, complaint: Complaint) -> Dict[str, Any]:
    """Run regex + optional Ollama extraction on Crime Additional Information & suspect details."""
    fields: List[tuple[str, str]] = []
    if complaint.crime_additional_info:
        fields.append(("crime_additional_info", complaint.crime_additional_info))
    try:
        suspect = json.loads(complaint.suspect_details_json or "{}")
    except json.JSONDecodeError:
        suspect = {}
    if isinstance(suspect, dict):
        for k, v in suspect.items():
            if v and str(v).strip():
                fields.append((f"suspect_details.{k}", str(v)))

    created_extractions = 0
    unique_indicator_ids: set[int] = set()
    injection_flags: List[Dict[str, str]] = []
    llm_status = "Not run (Ollama disabled)"
    llm_rejected: List[Dict[str, Any]] = []

    for field_name, text in fields:
        hits = detect_instruction_like_text(text)
        for h in hits:
            injection_flags.append({"field": field_name, "match": h})

        regex_cands = extract_with_regex(text, field_name)
        llm_cands, llm_status, rejected = extract_with_ollama(text, field_name)
        llm_rejected.extend(rejected)

        for cand in regex_cands + llm_cands:
            ind = _upsert_indicator(db, cand)
            unique_indicator_ids.add(ind.id)
            exists = (
                db.query(IndicatorExtraction)
                .filter(
                    IndicatorExtraction.complaint_id == complaint.id,
                    IndicatorExtraction.indicator_id == ind.id,
                    IndicatorExtraction.source_field == cand.source_field,
                    IndicatorExtraction.method == cand.method,
                )
                .first()
            )
            if exists is None:
                db.add(
                    IndicatorExtraction(
                        complaint_id=complaint.id,
                        indicator_id=ind.id,
                        source_field=cand.source_field,
                        raw_excerpt=cand.raw_excerpt,
                        method=cand.method,
                        verified_in_source=cand.verified_in_source,
                        defanged_restored=cand.defanged_restored,
                    )
                )
                created_extractions += 1

    db.flush()
    return {
        "complaint_id": complaint.id,
        "extractions_created": created_extractions,
        "indicators_linked": len(unique_indicator_ids),
        "spacy_status": _check_spacy_available(),
        "llm_status": llm_status,
        "llm_rejected": llm_rejected,
        "injection_flags": injection_flags,
    }
