from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.engines.source_auditor import fetch_and_scan_public_repo_or_file, scan_uploaded_artifact
from app.models.analysis import FileSample, SourceFinding
from app.routers.investigations import get_or_create_investigation
from app.schemas import RepoFetchRequest
from app.utils.helpers import loads_json


router = APIRouter(prefix="/api/scanner", tags=["Source & Static Scanner"])


@router.post("/upload")
async def upload_and_scan_file(
    file: UploadFile = File(...),
    investigation_id: int | None = Form(default=None),
    investigation_title: str | None = Form(default=None),
    db: Session = Depends(get_db),
):
    filename = file.filename or "uploaded_artifact.bin"
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds {settings.max_upload_bytes} bytes limit")

    inv = get_or_create_investigation(db, investigation_id, investigation_title or f"Static Audit: {filename}")
    try:
        return scan_uploaded_artifact(db, inv, filename, raw, source_origin="dashboard_upload")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/fetch-url")
def scan_remote_repo_or_file(payload: RepoFetchRequest, db: Session = Depends(get_db)):
    inv = get_or_create_investigation(db, payload.investigation_id, payload.investigation_title or "Remote Source Audit")
    try:
        return fetch_and_scan_public_repo_or_file(db, inv, payload.repo_or_file_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/samples")
def list_samples(investigation_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    q = db.query(FileSample)
    if investigation_id is not None:
        q = q.filter(FileSample.investigation_id == investigation_id)
    rows = q.order_by(FileSample.id.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "investigation_id": r.investigation_id,
            "filename": r.filename,
            "file_size": r.file_size,
            "mime_type": r.mime_type,
            "detected_type": r.detected_type,
            "sha256": r.sha256,
            "sha1": r.sha1,
            "md5": r.md5,
            "entropy": r.entropy,
            "source_origin": r.source_origin,
            "risk_score": r.risk_score,
            "severity": r.severity,
            "yara_matches": loads_json(r.yara_matches_json, []),
            "pe_info": loads_json(r.pe_info_json, {}),
            "doc_info": loads_json(r.doc_info_json, {}),
            "strings_summary": loads_json(r.strings_summary_json, {}),
            "extracted_iocs": loads_json(r.extracted_iocs_json, {}),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/source-findings")
def list_source_findings(
    investigation_id: int | None = Query(default=None),
    file_sample_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(SourceFinding)
    if investigation_id is not None:
        q = q.filter(SourceFinding.investigation_id == investigation_id)
    if file_sample_id is not None:
        q = q.filter(SourceFinding.file_sample_id == file_sample_id)
    if severity:
        q = q.filter(SourceFinding.severity == severity.lower())
    rows = q.order_by(SourceFinding.id.desc()).limit(300).all()
    return [
        {
            "id": s.id,
            "investigation_id": s.investigation_id,
            "file_sample_id": s.file_sample_id,
            "file_path": s.file_path,
            "language": s.language,
            "line_number": s.line_number,
            "rule_id": s.rule_id,
            "category": s.category,
            "severity": s.severity,
            "confidence": s.confidence,
            "snippet": s.snippet,
            "description": s.description,
            "remediation": s.remediation,
            "created_at": s.created_at.isoformat(),
        }
        for s in rows
    ]
