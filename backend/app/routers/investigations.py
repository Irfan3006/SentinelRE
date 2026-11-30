from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.investigation import Investigation
from app.schemas import InvestigationCreate, InvestigationOut, InvestigationUpdate
from app.utils.helpers import generate_case_code, loads_json, record_audit


router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


def get_or_create_investigation(db: Session, investigation_id: int | None, title: str | None) -> Investigation:
    if investigation_id is not None:
        inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found")
        return inv
    inv = Investigation(
        case_code=generate_case_code(),
        title=(title or "Ad-Hoc Malware & Infrastructure Investigation").strip(),
        description="Created automatically from investigation module.",
    )
    db.add(inv)
    db.flush()
    record_audit(db, "investigation_created", {"case_code": inv.case_code, "title": inv.title}, inv.id)
    return inv


@router.get("", response_model=list[InvestigationOut])
def list_investigations(db: Session = Depends(get_db)):
    return db.query(Investigation).order_by(Investigation.updated_at.desc()).all()


@router.post("", response_model=InvestigationOut, status_code=201)
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)):
    inv = Investigation(
        case_code=generate_case_code(),
        title=payload.title.strip(),
        description=payload.description,
        analyst_notes=payload.analyst_notes,
    )
    db.add(inv)
    db.flush()
    record_audit(db, "investigation_created", {"case_code": inv.case_code, "title": inv.title}, inv.id)
    db.commit()
    db.refresh(inv)
    return inv


@router.get("/{investigation_id}")
def get_investigation_detail(investigation_id: int, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    return {
        "investigation": {
            "id": inv.id,
            "case_code": inv.case_code,
            "title": inv.title,
            "description": inv.description,
            "status": inv.status,
            "risk_score": inv.risk_score,
            "severity": inv.severity,
            "analyst_notes": inv.analyst_notes,
            "created_at": inv.created_at.isoformat(),
            "updated_at": inv.updated_at.isoformat(),
        },
        "findings": [
            {
                "id": f.id,
                "module": f.module,
                "category": f.category,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "description": f.description,
                "evidence_ref": f.evidence_ref,
                "remediation": f.remediation,
                "data_status": f.data_status,
                "created_at": f.created_at.isoformat(),
            }
            for f in inv.findings
        ],
        "iocs": [
            {
                "id": i.id,
                "ioc_type": i.ioc_type,
                "value": i.value,
                "severity": i.severity,
                "confidence": i.confidence,
                "source_module": i.source_module,
                "tags": loads_json(i.tags_json, []),
                "first_seen": i.first_seen.isoformat(),
            }
            for i in inv.iocs
        ],
        "urls": [
            {
                "id": u.id,
                "normalized_url": u.normalized_url,
                "domain": u.domain,
                "http_status": u.http_status,
                "reputation_score": u.reputation_score,
                "risk_level": u.risk_level,
                "server_header": u.server_header,
                "redirect_chain": loads_json(u.redirect_chain_json, []),
                "indicators": loads_json(u.indicators_json, []),
                "data_status": u.data_status,
                "error_detail": u.error_detail,
            }
            for u in inv.url_analyses
        ],
        "file_samples": [
            {
                "id": s.id,
                "filename": s.filename,
                "file_size": s.file_size,
                "detected_type": s.detected_type,
                "sha256": s.sha256,
                "entropy": s.entropy,
                "risk_score": s.risk_score,
                "severity": s.severity,
                "yara_matches": loads_json(s.yara_matches_json, []),
                "created_at": s.created_at.isoformat(),
            }
            for s in inv.file_samples
        ],
        "osint_count": len(inv.osint_findings),
        "sandbox_jobs_count": len(inv.sandbox_jobs),
        "audit_logs": [
            {
                "id": a.id,
                "actor": a.actor,
                "action": a.action,
                "details": loads_json(a.details_json, {}),
                "created_at": a.created_at.isoformat(),
            }
            for a in sorted(inv.audit_logs, key=lambda x: x.created_at, reverse=True)[:50]
        ],
    }


@router.patch("/{investigation_id}", response_model=InvestigationOut)
def update_investigation(investigation_id: int, payload: InvestigationUpdate, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    if payload.title is not None:
        inv.title = payload.title.strip()
    if payload.description is not None:
        inv.description = payload.description
    if payload.status is not None:
        inv.status = payload.status
    if payload.analyst_notes is not None:
        inv.analyst_notes = payload.analyst_notes
    record_audit(db, "investigation_updated", {"status": inv.status}, inv.id)
    db.commit()
    db.refresh(inv)
    return inv


@router.delete("/{investigation_id}", status_code=204)
def delete_investigation(investigation_id: int, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    db.delete(inv)
    db.commit()
    return None
