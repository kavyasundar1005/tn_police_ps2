from difflib import SequenceMatcher
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.db.models.extraction import Indicator
from app.db.models.intelligence import CorrelationMatch, Domain, DomainStatus

STATUS_PRIORITY = [
    "Blacklisted",
    "Previously Actioned",
    "Under Monitoring",
    "Previously Reported",
    "Whitelisted/Benign",
    "New",
]


def _split_domain(domain: str) -> tuple[str, str]:
    parts = domain.lower().strip(".").split(".")
    if len(parts) < 2:
        return domain.lower(), ""
    return ".".join(parts[:-1]), parts[-1]


def _has_punycode(domain: str) -> bool:
    return "xn--" in domain.lower()


def compute_domain_primary_status(statuses: List[str]) -> str:
    for s in STATUS_PRIORITY:
        if s in statuses:
            return s
    return "New"


def add_domain_status(db: Session, domain: Domain, status_value: str, source: str = "system", set_by: int | None = None) -> None:
    existing = (
        db.query(DomainStatus)
        .filter(
            DomainStatus.domain_id == domain.id,
            DomainStatus.status == status_value,
            DomainStatus.active.is_(True),
        )
        .first()
    )
    if not existing:
        db.add(DomainStatus(domain_id=domain.id, status=status_value, source=source, set_by=set_by, active=True))
        db.flush()
    all_statuses = [
        s.status
        for s in db.query(DomainStatus)
        .filter(DomainStatus.domain_id == domain.id, DomainStatus.active.is_(True))
        .all()
    ]
    domain.primary_status = compute_domain_primary_status(all_statuses)
    db.flush()


def run_correlation_for_indicator(db: Session, indicator: Indicator) -> List[Dict[str, Any]]:
    """Find exact, look-alike/typo, TLD variant, and punycode candidate matches."""
    created: List[Dict[str, Any]] = []
    if indicator.indicator_type != "domain":
        return created

    others = (
        db.query(Indicator)
        .filter(Indicator.indicator_type == "domain", Indicator.id != indicator.id)
        .all()
    )
    base_a, tld_a = _split_domain(indicator.normalized_value)

    for other in others:
        base_b, tld_b = _split_domain(other.normalized_value)
        match_type = ""
        sim = 0.0

        if base_a == base_b and tld_a != tld_b:
            match_type = "tld_variant"
            sim = 0.92
        elif _has_punycode(indicator.normalized_value) or _has_punycode(other.normalized_value):
            ratio = SequenceMatcher(None, base_a, base_b).ratio()
            if ratio >= 0.7:
                match_type = "punycode"
                sim = round(ratio, 3)
        else:
            ratio = SequenceMatcher(None, base_a, base_b).ratio()
            if 0.78 <= ratio < 1.0:
                match_type = "typo" if abs(len(base_a) - len(base_b)) <= 2 else "lookalike"
                sim = round(ratio, 3)

        if not match_type:
            continue

        exists = (
            db.query(CorrelationMatch)
            .filter(
                CorrelationMatch.source_indicator_id == indicator.id,
                CorrelationMatch.target_indicator_id == other.id,
                CorrelationMatch.match_type == match_type,
            )
            .first()
        )
        if exists is None:
            db.add(
                CorrelationMatch(
                    source_indicator_id=indicator.id,
                    target_indicator_id=other.id,
                    match_type=match_type,
                    similarity_score=sim,
                    candidate_only=True,
                    details_json='{"note": "Similarity is a candidate only; requires human verification."}',
                )
            )
            created.append(
                {
                    "source": indicator.normalized_value,
                    "target": other.normalized_value,
                    "match_type": match_type,
                    "similarity_score": sim,
                    "candidate_only": True,
                }
            )
    db.flush()
    return created
