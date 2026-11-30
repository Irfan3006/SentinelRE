from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SandboxJob(Base):
    __tablename__ = "sandbox_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    file_sample_id: Mapped[int | None] = mapped_column(ForeignKey("file_samples.id", ondelete="SET NULL"), index=True, nullable=True)
    vm_name: Mapped[str] = mapped_column(String(128), nullable=False)
    snapshot_name: Mapped[str] = mapped_column(String(128), nullable=False)
    vswitch_name: Mapped[str] = mapped_column(String(128), nullable=False)
    job_mode: Mapped[str] = mapped_column(String(32), default="blueprint_manifest", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True, nullable=False)
    script_path: Mapped[str] = mapped_column(Text, default="", nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    telemetry_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="sandbox_jobs")
    file_sample = relationship("FileSample", back_populates="sandbox_jobs")
