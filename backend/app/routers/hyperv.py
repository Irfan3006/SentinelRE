from __future__ import annotations

from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import BASE_DIR
from app.database import get_db
from app.engines.hyperv_lab import (
    create_sandbox_job,
    ingest_sandbox_telemetry,
    probe_hyperv_environment,
    serialize_sandbox_job,
)
from app.models.analysis import FileSample
from app.models.hyperv import SandboxJob
from app.models.investigation import Investigation
from app.schemas import SandboxJobCreate, SandboxTelemetrySubmit


router = APIRouter(prefix="/api/hyperv", tags=["Hyper-V Lab"])


@router.get("/status")
def hyperv_environment_status():
    return probe_hyperv_environment()


@router.get("/scripts")
def list_hyperv_scripts():
    hyperv_dir = BASE_DIR.parent / "hyperv"
    scripts = []
    if hyperv_dir.exists():
        for p in sorted(hyperv_dir.glob("*.ps1")):
            scripts.append({"name": p.name, "path": str(p), "content": p.read_text(encoding="utf-8")})
    return {"scripts": scripts}


@router.get("/jobs")
def list_sandbox_jobs(db: Session = Depends(get_db)):
    rows = db.query(SandboxJob).order_by(SandboxJob.id.desc()).limit(100).all()
    return [serialize_sandbox_job(r) for r in rows]


@router.post("/jobs", status_code=201)
def queue_sandbox_job(payload: SandboxJobCreate, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == payload.investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    sample = None
    if payload.file_sample_id is not None:
        sample = db.query(FileSample).filter(FileSample.id == payload.file_sample_id).first()
        if not sample:
            raise HTTPException(status_code=404, detail="FileSample not found")
    return create_sandbox_job(
        db=db,
        investigation=inv,
        file_sample=sample,
        vm_name=payload.vm_name,
        snapshot_name=payload.snapshot_name,
        vswitch_name=payload.vswitch_name,
        notes=payload.notes,
    )


@router.post("/jobs/{job_id}/telemetry")
def submit_job_telemetry(job_id: int, payload: SandboxTelemetrySubmit, db: Session = Depends(get_db)):
    try:
        return ingest_sandbox_telemetry(db, job_id, payload.status, payload.telemetry, payload.notes)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
