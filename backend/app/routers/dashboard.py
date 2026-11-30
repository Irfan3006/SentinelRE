from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.analysis import FileSample, SourceFinding
from app.models.dataset import DatasetRecord
from app.models.hyperv import SandboxJob
from app.models.infrastructure import UrlAnalysis
from app.models.investigation import Finding, IOC, Investigation
from app.models.osint import OsintFinding


router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/overview")
def get_dashboard_overview(db: Session = Depends(get_db)):
    total_investigations = db.query(func.count(Investigation.id)).scalar() or 0
    urls_analyzed = db.query(func.count(UrlAnalysis.id)).scalar() or 0
    files_analyzed = db.query(func.count(FileSample.id)).scalar() or 0
    unique_iocs = db.query(func.count(func.distinct(IOC.normalized_value))).scalar() or 0
    malware_samples = (
        db.query(func.count(FileSample.id))
        .filter(FileSample.severity.in_(["critical", "high"]))
        .scalar()
        or 0
    ) + (
        db.query(func.count(DatasetRecord.id))
        .filter((DatasetRecord.verified_verdict == "malicious") | ((DatasetRecord.verified_verdict == "") & (DatasetRecord.auto_verdict == "malicious")))
        .scalar()
        or 0
    )
    dataset_records = db.query(func.count(DatasetRecord.id)).scalar() or 0
    pending_labeling_tasks = (
        db.query(func.count(DatasetRecord.id))
        .filter(DatasetRecord.label_status.in_(["unlabeled", "auto_suggested"]))
        .scalar()
        or 0
    )
    critical_findings = (
        db.query(func.count(Finding.id)).filter(Finding.severity == "critical").scalar() or 0
    ) + (
        db.query(func.count(SourceFinding.id)).filter(SourceFinding.severity == "critical").scalar() or 0
    )

    recent_investigations = [
        {
            "id": inv.id,
            "case_code": inv.case_code,
            "title": inv.title,
            "status": inv.status,
            "risk_score": inv.risk_score,
            "severity": inv.severity,
            "created_at": inv.created_at.isoformat(),
            "updated_at": inv.updated_at.isoformat(),
        }
        for inv in db.query(Investigation).order_by(Investigation.updated_at.desc()).limit(8).all()
    ]

    sev_rows = db.query(Finding.severity, func.count(Finding.id)).group_by(Finding.severity).all()
    src_sev_rows = db.query(SourceFinding.severity, func.count(SourceFinding.id)).group_by(SourceFinding.severity).all()
    sev_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for s, c in sev_rows + src_sev_rows:
        if s in sev_dist:
            sev_dist[s] += c

    ioc_rows = db.query(IOC.ioc_type, func.count(IOC.id)).group_by(IOC.ioc_type).all()
    top_families = (
        db.query(DatasetRecord.auto_family, func.count(DatasetRecord.id))
        .filter(DatasetRecord.auto_family != "")
        .group_by(DatasetRecord.auto_family)
        .order_by(func.count(DatasetRecord.id).desc())
        .limit(6)
        .all()
    )

    osint_real = db.query(func.count(OsintFinding.id)).filter(OsintFinding.data_status == "real_observed").scalar() or 0
    sandbox_jobs = db.query(func.count(SandboxJob.id)).scalar() or 0

    return {
        "metrics": {
            "total_investigations": total_investigations,
            "urls_analyzed": urls_analyzed,
            "files_analyzed": files_analyzed,
            "unique_iocs": unique_iocs,
            "malware_samples": malware_samples,
            "dataset_records": dataset_records,
            "pending_labeling_tasks": pending_labeling_tasks,
            "critical_findings": critical_findings,
        },
        "recent_investigations": recent_investigations,
        "severity_distribution": [{"severity": k, "count": v} for k, v in sev_dist.items()],
        "ioc_breakdown": [{"type": t, "count": c} for t, c in ioc_rows],
        "threat_intel_overview": {
            "osint_observed_findings": osint_real,
            "sandbox_jobs_total": sandbox_jobs,
            "top_malware_families": [{"family": f, "count": c} for f, c in top_families],
        },
    }
