import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models.intelligence import Domain, EvidenceAccessLog, EvidenceItem
from app.db.models.payment import BsaCertificate


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def store_immutable_evidence(
    db: Session,
    *,
    domain_id: int,
    item_type: str,
    content: bytes,
    extension: str,
    source_reference: str,
    capture_id: int | None = None,
    metadata: Dict[str, Any] | None = None,
) -> EvidenceItem:
    settings = get_settings()
    ev_dir = Path(settings.EVIDENCE_DIR) / f"domain_{domain_id}"
    ev_dir.mkdir(parents=True, exist_ok=True)
    sha256 = hashlib.sha256(content).hexdigest()
    filename = f"{item_type}_{sha256[:12]}_{uuid4().hex[:6]}.{extension.lstrip('.')}"
    path = ev_dir / filename
    path.write_bytes(content)

    item = EvidenceItem(
        domain_id=domain_id,
        capture_id=capture_id,
        item_type=item_type,
        storage_path=str(path),
        sha256=sha256,
        source_reference=source_reference,
        metadata_json=json.dumps(metadata or {}, default=str),
        integrity_status="Verified",
        last_integrity_check_at=datetime.now(timezone.utc),
    )
    db.add(item)
    db.flush()
    return item


def verify_evidence_integrity(db: Session, evidence_id: int, user_id: int) -> Dict[str, Any]:
    item = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if item is None:
        return {"found": False, "valid": False, "reason": "Evidence item not found"}
    path = Path(item.storage_path)
    now = datetime.now(timezone.utc)
    if not path.exists():
        item.integrity_status = "Missing"
        item.last_integrity_check_at = now
        db.add(EvidenceAccessLog(evidence_id=item.id, user_id=user_id, action="integrity_check_missing"))
        db.flush()
        return {"found": True, "valid": False, "status": "Missing", "expected_sha256": item.sha256, "actual_sha256": None}

    actual = compute_file_sha256(path)
    valid = actual == item.sha256
    item.integrity_status = "Verified" if valid else "Tampered"
    item.last_integrity_check_at = now
    db.add(EvidenceAccessLog(evidence_id=item.id, user_id=user_id, action="integrity_check_pass" if valid else "integrity_check_fail"))
    db.flush()
    return {
        "found": True,
        "valid": valid,
        "status": item.integrity_status,
        "expected_sha256": item.sha256,
        "actual_sha256": actual,
        "checked_at": now.isoformat(),
    }


def generate_bsa63_draft_certificate(db: Session, domain: Domain, user_id: int) -> BsaCertificate:
    """Generate a draft Bharatiya Sakshya Adhiniyam Section 63 certificate with SHA-256 hashes."""
    items = db.query(EvidenceItem).filter(EvidenceItem.domain_id == domain.id).order_by(EvidenceItem.id.asc()).all()
    manifest: List[Dict[str, Any]] = [
        {
            "evidence_id": i.id,
            "item_type": i.item_type,
            "sha256": i.sha256,
            "source_reference": i.source_reference,
            "captured_at": i.captured_at.isoformat(),
            "integrity_status": i.integrity_status,
        }
        for i in items
    ]
    lines = [
        "DRAFT CERTIFICATE UNDER SECTION 63 OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023",
        "(FOR HUMAN COMPLETION, LEGAL REVIEW AND SIGNATURE — NOT AUTO-SIGNED)",
        "",
        f"Subject Domain: {domain.domain_name}",
        f"Generated At (UTC): {datetime.now(timezone.utc).isoformat()}",
        "",
        "Electronic Records & SHA-256 Hashes:",
    ]
    if not manifest:
        lines.append("  - No immutable evidence files stored yet for this domain.")
    else:
        for m in manifest:
            lines.append(
                f"  - Evidence #{m['evidence_id']} ({m['item_type']}): SHA-256={m['sha256']} | Captured={m['captured_at']}"
            )
    lines.extend(
        [
            "",
            "Device / System Particulars: [To be completed by authorised officer]",
            "Officer Name / Rank / Signature: ___________________________",
            "Date & Place: ___________________________",
        ]
    )

    cert = BsaCertificate(
        domain_id=domain.id,
        evidence_ids_json=json.dumps([i.id for i in items]),
        hashes_manifest_json=json.dumps(manifest),
        draft_text="\n".join(lines),
        status="draft",
        generated_by=user_id,
    )
    db.add(cert)
    db.flush()
    return cert
