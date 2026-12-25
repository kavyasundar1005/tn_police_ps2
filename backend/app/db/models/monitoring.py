from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class MonitorSchedule(Base):
    __tablename__ = "monitor_schedules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=360, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)


class MonitorAlert(Base):
    __tablename__ = "monitor_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("monitor_schedules.id"), nullable=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    change_type: Mapped[str] = mapped_column(String(64), nullable=False)
    before_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    after_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    acknowledged_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class WebsiteRecord(Base):
    __tablename__ = "website_records"

    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), primary_key=True)
    complaint_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    final_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    website_type: Mapped[str] = mapped_column(String(128), default="Unknown", nullable=False)
    fraud_type: Mapped[str] = mapped_column(String(128), default="Unknown", nullable=False)
    blacklist_status: Mapped[str] = mapped_column(String(16), default="Unknown", nullable=False)  # Yes/No/Unknown
    blacklist_detail: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    blacklist_source: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hosting_ip: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    payment_mode: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    payment_gateway: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    anonymous_transfer: Mapped[str] = mapped_column(String(32), default="Unknown", nullable=False)
    suspicious_payment_indicator: Mapped[str] = mapped_column(String(32), default="Unknown", nullable=False)
    payment_red_flags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    website_red_flags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    red_flag_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(32), default="Not checked", nullable=False)
    ai_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    human_verification: Mapped[str] = mapped_column(String(64), default="Pending", nullable=False)
    reviewer_remarks: Mapped[str] = mapped_column(Text, default="", nullable=False)
    action_recommended: Mapped[str] = mapped_column(String(64), default="Verify", nullable=False)
    capture_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
