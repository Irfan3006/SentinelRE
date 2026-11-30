from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import BigInteger, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DatasetBatch(Base):
    __tablename__ = "dataset_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    file_format: Mapped[str] = mapped_column(String(32), nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    inserted_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rejected_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    records = relationship("DatasetRecord", back_populates="batch")


class DatasetRecord(Base):
    """Malware dataset table indexed for scalable ingestion and lookup up to 1M+ rows."""

    __tablename__ = "dataset_records"
    __table_args__ = (
        Index("ix_dataset_status_verdict", "label_status", "auto_verdict"),
        Index("ix_dataset_verified_family", "verified_verdict", "verified_family"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    sha1: Mapped[str] = mapped_column(String(40), index=True, default="", nullable=False)
    md5: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    sample_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    file_type: Mapped[str] = mapped_column(String(64), index=True, default="unknown", nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    source_feed: Mapped[str] = mapped_column(String(128), index=True, default="manual_import", nullable=False)
    primary_ioc: Mapped[str] = mapped_column(String(512), index=True, default="", nullable=False)
    iocs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    tags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)

    # Automated labeling outputs (strictly separated from verified ground truth)
    auto_verdict: Mapped[str] = mapped_column(String(32), index=True, default="unknown", nullable=False)
    auto_family: Mapped[str] = mapped_column(String(128), index=True, default="", nullable=False)
    auto_category: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    auto_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    auto_rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Manual analyst verification ground truth
    label_status: Mapped[str] = mapped_column(String(32), index=True, default="unlabeled", nullable=False)
    verified_verdict: Mapped[str] = mapped_column(String(32), index=True, default="", nullable=False)
    verified_family: Mapped[str] = mapped_column(String(128), index=True, default="", nullable=False)
    verified_category: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    verified_by: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    batch_id: Mapped[int | None] = mapped_column(ForeignKey("dataset_batches.id", ondelete="SET NULL"), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    batch = relationship("DatasetBatch", back_populates="records")
    history = relationship("LabelHistory", back_populates="record", cascade="all, delete-orphan")


class LabelHistory(Base):
    __tablename__ = "label_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    record_id: Mapped[int] = mapped_column(ForeignKey("dataset_records.id", ondelete="CASCADE"), index=True, nullable=False)
    actor: Mapped[str] = mapped_column(String(128), default="auto-labeler", nullable=False)
    change_type: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_verdict: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    new_verdict: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    previous_family: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    new_family: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    record = relationship("DatasetRecord", back_populates="history")
