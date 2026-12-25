import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.db.models.auth import AuditLog

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    timestamp_iso: str,
    actor_user_id: Optional[int],
    action: str,
    entity_type: str,
    entity_id: Optional[str],
    details_json: str,
    ip_address: Optional[str],
) -> str:
    payload = "|".join(
        [
            prev_hash,
            timestamp_iso,
            str(actor_user_id or ""),
            action,
            entity_type,
            str(entity_id or ""),
            details_json,
            str(ip_address or ""),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    action: str,
    entity_type: str,
    actor_user_id: Optional[int] = None,
    entity_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> AuditLog:
    last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    ts = datetime.now(timezone.utc)
    ts_iso = ts.isoformat()
    details_str = json.dumps(details or {}, sort_keys=True, default=str)
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        timestamp_iso=ts_iso,
        actor_user_id=actor_user_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details_json=details_str,
        ip_address=ip_address,
    )
    row = AuditLog(
        timestamp=ts,
        actor_user_id=actor_user_id,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        details_json=details_str,
        ip_address=ip_address,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Recompute the SHA-256 chain across all audit log rows."""
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked": len(rows),
                "broken_at_id": row.id,
                "reason": "prev_hash mismatch",
            }
        ts = row.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        recomputed = _compute_entry_hash(
            prev_hash=row.prev_hash,
            timestamp_iso=ts.isoformat(),
            actor_user_id=row.actor_user_id,
            action=row.action,
            entity_type=row.entity_type,
            entity_id=row.entity_id,
            details_json=row.details_json,
            ip_address=row.ip_address,
        )
        if row.entry_hash != recomputed:
            return {
                "valid": False,
                "checked": len(rows),
                "broken_at_id": row.id,
                "reason": "entry_hash mismatch",
            }
        expected_prev = row.entry_hash
    return {"valid": True, "checked": len(rows), "broken_at_id": None, "reason": None}
