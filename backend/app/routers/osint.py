from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.engines.osint_engine import collect_osint
from app.models.osint import OsintFinding
from app.routers.investigations import get_or_create_investigation
from app.schemas import OsintSearchRequest
from app.utils.helpers import loads_json


router = APIRouter(prefix="/api/osint", tags=["OSINT Intelligence"])


@router.post("/collect")
def run_osint_collection(payload: OsintSearchRequest, db: Session = Depends(get_db)):
    inv = get_or_create_investigation(db, payload.investigation_id, payload.investigation_title or f"OSINT Recon: {payload.target}")
    return collect_osint(
        db=db,
        investigation=inv,
        target=payload.target,
        target_type=payload.target_type,
        include_crtsh=payload.include_crtsh,
        include_github=payload.include_github,
        include_public_feeds=payload.include_public_feeds,
        include_rdap=payload.include_rdap,
    )


@router.get("/findings")
def list_osint_findings(
    investigation_id: int | None = Query(default=None),
    source_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(OsintFinding)
    if investigation_id is not None:
        q = q.filter(OsintFinding.investigation_id == investigation_id)
    if source_type:
        q = q.filter(OsintFinding.source_type == source_type)

    rows = q.order_by(OsintFinding.collected_at.desc()).limit(200).all()
    return [
        {
            "id": r.id,
            "investigation_id": r.investigation_id,
            "query_target": r.query_target,
            "source_name": r.source_name,
            "source_type": r.source_type,
            "indicator_value": r.indicator_value,
            "indicator_type": r.indicator_type,
            "title": r.title,
            "summary": r.summary,
            "source_url": r.source_url,
            "dork_query": r.dork_query,
            "confidence": r.confidence,
            "data_status": r.data_status,
            "collected_at": r.collected_at.isoformat(),
            "raw_evidence": loads_json(r.raw_evidence_json, {}),
        }
        for r in rows
    ]
