from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class OsintFinding(Base):
    __tablename__ = "osint_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    query_target: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    source_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(64), default="reference", nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    dork_query: Mapped[str] = mapped_column(Text, default="", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.6, nullable=False)
    dedup_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    data_status: Mapped[str] = mapped_column(String(32), default="real_observed", nullable=False)
    raw_evidence_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    investigation = relationship("Investigation", back_populates="osint_findings")
