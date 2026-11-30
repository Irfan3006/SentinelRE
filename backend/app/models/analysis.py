from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import BigInteger, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FileSample(Base):
    __tablename__ = "file_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream", nullable=False)
    detected_type: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    sha1: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    md5: Mapped[str] = mapped_column(String(32), nullable=False)
    entropy: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    quarantine_path: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_origin: Mapped[str] = mapped_column(String(64), default="upload", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="informational", index=True, nullable=False)
    pe_info_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    doc_info_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    strings_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    yara_matches_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    extracted_iocs_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="file_samples")
    source_findings = relationship("SourceFinding", back_populates="file_sample", cascade="all, delete-orphan")
    sandbox_jobs = relationship("SandboxJob", back_populates="file_sample")


class SourceFinding(Base):
    __tablename__ = "source_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    file_sample_id: Mapped[int | None] = mapped_column(ForeignKey("file_samples.id", ondelete="CASCADE"), index=True, nullable=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    language: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    line_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.8, nullable=False)
    snippet: Mapped[str] = mapped_column(Text, default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="source_findings")
    file_sample = relationship("FileSample", back_populates="source_findings")
