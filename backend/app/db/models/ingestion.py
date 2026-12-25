from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IngestionBatch(Base):
    __tablename__ = "ingestion_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_type: Mapped[str] = mapped_column(String(16), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    stored_path: Mapped[str] = mapped_column(String(512), nullable=False)
    column_mapping_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    accepted_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rejected_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="uploaded", nullable=False)
    llm_extraction_status: Mapped[str] = mapped_column(String(64), default="Not run", nullable=False)
    spacy_extraction_status: Mapped[str] = mapped_column(String(64), default="Not run", nullable=False)
    uploaded_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    complaints: Mapped[list["Complaint"]] = relationship(back_populates="batch")
    rejected: Mapped[list["IngestionRejectedRow"]] = relationship(back_populates="batch")


class IngestionRejectedRow(Base):
    __tablename__ = "ingestion_rejected_rows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[int] = mapped_column(ForeignKey("ingestion_batches.id"), nullable=False, index=True)
    row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_data_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    reason: Mapped[str] = mapped_column(String(512), nullable=False)

    batch: Mapped["IngestionBatch"] = relationship(back_populates="rejected")


class Complaint(Base):
    __tablename__ = "complaints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[int] = mapped_column(ForeignKey("ingestion_batches.id"), nullable=False, index=True)
    external_complaint_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    crime_category: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    crime_additional_info: Mapped[str] = mapped_column(Text, default="", nullable=False)
    suspect_details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    reported_date: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    raw_row_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    batch: Mapped["IngestionBatch"] = relationship(back_populates="complaints")
    extractions: Mapped[list["IndicatorExtraction"]] = relationship(back_populates="complaint")
