from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.engines.dataset_pipeline import (
    export_dataset_records,
    get_dataset_stats,
    ingest_dataset_stream,
    run_automated_labeling_batch,
    verify_dataset_record,
)
from app.models.dataset import DatasetRecord, LabelHistory
from app.schemas import AutoLabelRunRequest, VerifyLabelRequest
from app.utils.helpers import loads_json


router = APIRouter(prefix="/api/dataset", tags=["Malware Dataset & Labeling"])


@router.post("/import")
async def import_dataset_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    filename = file.filename or "dataset.jsonl"
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Dataset file is empty")
    if len(raw) > settings.max_dataset_upload_bytes:
        raise HTTPException(status_code=413, detail="Dataset file exceeds upload size limit")
    try:
        return ingest_dataset_stream(db, filename, raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/stats")
def dataset_statistics(db: Session = Depends(get_db)):
    return get_dataset_stats(db)


@router.get("/records")
def query_dataset_records(
    search: str | None = Query(default=None),
    label_status: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    family: str | None = Query(default=None),
    file_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    q = db.query(DatasetRecord)
    if search:
        s = f"%{search.strip()}%"
        q = q.filter(
            or_(
                DatasetRecord.sha256.ilike(s),
                DatasetRecord.sample_name.ilike(s),
                DatasetRecord.primary_ioc.ilike(s),
                DatasetRecord.auto_family.ilike(s),
                DatasetRecord.verified_family.ilike(s),
            )
        )
    if label_status:
        q = q.filter(DatasetRecord.label_status == label_status)
    if verdict:
        q = q.filter(or_(DatasetRecord.verified_verdict == verdict, DatasetRecord.auto_verdict == verdict))
    if family:
        f = f"%{family.strip()}%"
        q = q.filter(or_(DatasetRecord.verified_family.ilike(f), DatasetRecord.auto_family.ilike(f)))
    if file_type:
        q = q.filter(DatasetRecord.file_type == file_type.lower())

    total = q.count()
    rows = q.order_by(DatasetRecord.id.desc()).offset(offset).limit(limit).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "records": [
            {
                "id": r.id,
                "sha256": r.sha256,
                "sha1": r.sha1,
                "md5": r.md5,
                "sample_name": r.sample_name,
                "file_type": r.file_type,
                "file_size": r.file_size,
                "source_feed": r.source_feed,
                "primary_ioc": r.primary_ioc,
                "iocs": loads_json(r.iocs_json, []),
                "tags": loads_json(r.tags_json, []),
                "auto_verdict": r.auto_verdict,
                "auto_family": r.auto_family,
                "auto_category": r.auto_category,
                "auto_confidence": r.auto_confidence,
                "auto_rationale": r.auto_rationale,
                "label_status": r.label_status,
                "verified_verdict": r.verified_verdict,
                "verified_family": r.verified_family,
                "verified_category": r.verified_category,
                "verified_by": r.verified_by,
                "verified_at": r.verified_at.isoformat() if r.verified_at else None,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/auto-label")
def trigger_automated_labeling(payload: AutoLabelRunRequest, db: Session = Depends(get_db)):
    return run_automated_labeling_batch(db, batch_limit=payload.batch_limit, only_unlabeled=payload.only_unlabeled)


@router.post("/records/{record_id}/verify")
def verify_record_endpoint(record_id: int, payload: VerifyLabelRequest, db: Session = Depends(get_db)):
    try:
        r = verify_dataset_record(
            db,
            record_id=record_id,
            verified_verdict=payload.verified_verdict,
            verified_family=payload.verified_family,
            verified_category=payload.verified_category,
            verified_by=payload.verified_by,
            notes=payload.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    return {
        "id": r.id,
        "sha256": r.sha256,
        "label_status": r.label_status,
        "verified_verdict": r.verified_verdict,
        "verified_family": r.verified_family,
        "verified_category": r.verified_category,
        "verified_by": r.verified_by,
        "verified_at": r.verified_at.isoformat() if r.verified_at else None,
    }


@router.get("/records/{record_id}/history")
def get_record_label_history(record_id: int, db: Session = Depends(get_db)):
    rows = db.query(LabelHistory).filter(LabelHistory.record_id == record_id).order_by(LabelHistory.created_at.desc()).all()
    return [
        {
            "id": h.id,
            "actor": h.actor,
            "change_type": h.change_type,
            "previous_verdict": h.previous_verdict,
            "new_verdict": h.new_verdict,
            "previous_family": h.previous_family,
            "new_family": h.new_family,
            "confidence": h.confidence,
            "notes": h.notes,
            "created_at": h.created_at.isoformat(),
        }
        for h in rows
    ]


@router.get("/export")
def export_dataset(
    fmt: str = Query(default="jsonl", pattern="^(csv|json|jsonl)$"),
    only_verified: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    content = export_dataset_records(db, fmt=fmt, only_verified=only_verified)
    media = "text/csv" if fmt == "csv" else "application/json"
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="sentinelre_dataset.{fmt}"'},
    )
