from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PaymentIdentifier(Base):
    __tablename__ = "payment_identifiers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("captures.id"), nullable=True)
    mode: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)  # page, qr_ocr, complaint, victim_upload
    ocr_unverified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    beneficiary_visible: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class PaymentAssessment(Base):
    __tablename__ = "payment_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("captures.id"), nullable=True)
    payment_modes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    gateway_identified: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    gateway_domain: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    beneficiary_visible: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    anonymous_indicator: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspicious_indicator: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    unauthorised_gateway: Mapped[str] = mapped_column(String(32), default="Requires Verification", nullable=False)
    triggered_flags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    flag_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    payment_risk_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    verification_status: Mapped[str] = mapped_column(String(32), default="Pending", nullable=False)
    verified_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VictimEvidenceUpload(Base):
    __tablename__ = "victim_evidence_uploads"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    complaint_id: Mapped[int | None] = mapped_column(ForeignKey("complaints.id"), nullable=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    uploaded_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class BsaCertificate(Base):
    __tablename__ = "bsa_certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    evidence_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    hashes_manifest_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    draft_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)
    generated_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    signed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
