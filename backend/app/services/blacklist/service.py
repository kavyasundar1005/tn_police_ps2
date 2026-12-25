import json
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.db.models.intelligence import BlacklistEntry, BlacklistMatch, BlacklistSource, Domain
from app.services.correlation.similarity import add_domain_status


def check_domain_against_blacklists(db: Session, domain: Domain) -> Dict[str, Any]:
    """Check a domain against all active pluggable blacklist sources.

    A blacklist match is an intelligence indicator only, never by itself a finding of fraud.
    """
    sources = db.query(BlacklistSource).filter(BlacklistSource.is_active.is_(True)).all()
    if not sources:
        return {
            "result": "Unknown",
            "blacklist_status": "Unknown",
            "source_name": "No active blacklist sources configured",
            "matches": [],
        }

    matches: List[Dict[str, Any]] = []
    final_result = "Not Found"

    for src in sources:
        entry = (
            db.query(BlacklistEntry)
            .filter(
                BlacklistEntry.source_id == src.id,
                BlacklistEntry.indicator_value == domain.domain_name.lower(),
            )
            .first()
        )
        if entry:
            res_label = "Confirmed Blacklisted" if src.reliability.lower() == "high" else "Reported"
            if res_label == "Confirmed Blacklisted":
                final_result = "Confirmed Blacklisted"
                add_domain_status(db, domain, "Blacklisted", source=src.name)
            elif final_result != "Confirmed Blacklisted":
                final_result = "Reported"
                add_domain_status(db, domain, "Previously Reported", source=src.name)

            match = BlacklistMatch(
                domain_id=domain.id,
                source_id=src.id,
                entry_id=entry.id,
                result=res_label,
                details_json=json.dumps(
                    {
                        "source": src.name,
                        "data_date": entry.data_date or src.data_date,
                        "reason": entry.reason,
                        "reliability": src.reliability,
                        "earlier_complaints": entry.earlier_complaints,
                        "earlier_blocking": entry.earlier_blocking,
                        "related_domains": json.loads(entry.related_domains_json or "[]"),
                    }
                ),
            )
            db.add(match)
            matches.append(
                {
                    "source": src.name,
                    "result": res_label,
                    "data_date": entry.data_date or src.data_date,
                    "reason": entry.reason,
                    "reliability": src.reliability,
                    "earlier_complaints": entry.earlier_complaints,
                    "earlier_blocking": entry.earlier_blocking,
                    "related_domains": json.loads(entry.related_domains_json or "[]"),
                }
            )
        else:
            db.add(
                BlacklistMatch(
                    domain_id=domain.id,
                    source_id=src.id,
                    entry_id=None,
                    result="Not Found",
                    details_json=json.dumps({"source": src.name, "reliability": src.reliability}),
                )
            )

    db.flush()
    # Consolidated Blacklist Status: Yes only if Confirmed, No only if Not Found, otherwise Unknown
    if final_result == "Confirmed Blacklisted":
        consolidated = "Yes"
    elif final_result == "Not Found":
        consolidated = "No"
    else:
        consolidated = "Unknown"

    return {
        "result": final_result,
        "blacklist_status": consolidated,
        "source_name": matches[0]["source"] if matches else sources[0].name,
        "matches": matches,
    }
