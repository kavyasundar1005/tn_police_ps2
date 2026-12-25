from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "normalized_value", name="uq_indicator_type_value"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    platform: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    display_value: Mapped[str] = mapped_column(String(512), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    extractions: Mapped[list["IndicatorExtraction"]] = relationship(back_populates="indicator")


class IndicatorExtraction(Base):
    __tablename__ = "indicator_extractions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    complaint_id: Mapped[int] = mapped_column(ForeignKey("complaints.id"), nullable=False, index=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id"), nullable=False, index=True)
    source_field: Mapped[str] = mapped_column(String(128), nullable=False)
    raw_excerpt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    method: Mapped[str] = mapped_column(String(32), nullable=False)  # regex, spacy, llm
    verified_in_source: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    defanged_restored: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    complaint: Mapped["Complaint"] = relationship(back_populates="extractions")
    indicator: Mapped["Indicator"] = relationship(back_populates="extractions")
