from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.config import REPORTS_DIR
from app.database import get_db
from app.engines.report_generator import (
    export_investigation_csv,
    export_investigation_json,
    generate_pdf_report,
)
from app.models.investigation import Investigation
from app.utils.helpers import record_audit


router = APIRouter(prefix="/api/reports", tags=["Reports & Exports"])


@router.get("/list")
def list_generated_reports():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = []
    for p in sorted(REPORTS_DIR.glob("*.pdf"), key=lambda x: x.stat().st_mtime, reverse=True):
        files.append({"filename": p.name, "size_bytes": p.stat().st_size, "created_at": p.stat().st_mtime})
    return {"reports": files}


@router.post("/{investigation_id}/generate-pdf")
def create_investigation_pdf(investigation_id: int, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    pdf_path = generate_pdf_report(db, inv)
    record_audit(db, "pdf_report_generated", {"filename": pdf_path.name}, inv.id)
    db.commit()
    return {
        "filename": pdf_path.name,
        "download_url": f"/api/reports/download/{pdf_path.name}",
        "size_bytes": pdf_path.stat().st_size,
    }


@router.get("/download/{filename}")
def download_pdf_by_name(filename: str):
    safe_name = filename.replace("..", "").replace("/", "").replace("\\", "")
    target = REPORTS_DIR / safe_name
    if not target.exists():
        raise HTTPException(status_code=404, detail="PDF report not found")
    return FileResponse(path=str(target), media_type="application/pdf", filename=safe_name)


@router.get("/{investigation_id}/export-json")
def download_investigation_json(investigation_id: int, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    out = export_investigation_json(inv)
    return FileResponse(path=str(out), media_type="application/json", filename=out.name)


@router.get("/{investigation_id}/export-csv")
def download_investigation_csv(investigation_id: int, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    out = export_investigation_csv(inv)
    return FileResponse(path=str(out), media_type="text/csv", filename=out.name)
