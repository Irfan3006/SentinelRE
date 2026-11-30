from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.engines.url_infra import analyze_bulk_urls
from app.models.infrastructure import DomainIntel, IpIntel, SslCert, UrlAnalysis
from app.routers.investigations import get_or_create_investigation
from app.schemas import BulkUrlRequest
from app.utils.helpers import loads_json


router = APIRouter(prefix="/api/url-infra", tags=["URL & Infrastructure"])


@router.post("/bulk-analyze")
def run_bulk_url_analysis(payload: BulkUrlRequest, db: Session = Depends(get_db)):
    inv = get_or_create_investigation(
        db,
        payload.investigation_id,
        payload.investigation_title or f"Infrastructure Inspection ({len(payload.urls)} Targets)",
    )
    return analyze_bulk_urls(
        db=db,
        investigation=inv,
        urls=payload.urls,
        enumerate_subs=payload.enumerate_subdomains,
        check_http=payload.check_http_headers,
        check_tls=payload.check_tls,
        check_rdap=payload.check_rdap,
    )


@router.get("/records")
def list_infrastructure_records(
    investigation_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    uq = db.query(UrlAnalysis)
    dq = db.query(DomainIntel)
    iq = db.query(IpIntel)
    cq = db.query(SslCert)
    if investigation_id is not None:
        uq = uq.filter(UrlAnalysis.investigation_id == investigation_id)
        dq = dq.filter(DomainIntel.investigation_id == investigation_id)
        iq = iq.filter(IpIntel.investigation_id == investigation_id)
        cq = cq.filter(SslCert.investigation_id == investigation_id)

    return {
        "urls": [
            {
                "id": u.id,
                "investigation_id": u.investigation_id,
                "normalized_url": u.normalized_url,
                "domain": u.domain,
                "port": u.port,
                "final_url": u.final_url,
                "http_status": u.http_status,
                "server_header": u.server_header,
                "redirect_chain": loads_json(u.redirect_chain_json, []),
                "headers": loads_json(u.headers_json, {}),
                "reputation_score": u.reputation_score,
                "risk_level": u.risk_level,
                "indicators": loads_json(u.indicators_json, []),
                "data_status": u.data_status,
                "error_detail": u.error_detail,
                "created_at": u.created_at.isoformat(),
            }
            for u in uq.order_by(UrlAnalysis.id.desc()).limit(100).all()
        ],
        "domains": [
            {
                "id": d.id,
                "investigation_id": d.investigation_id,
                "domain": d.domain,
                "registrar": d.registrar,
                "whois_created": d.whois_created,
                "whois_expires": d.whois_expires,
                "rdap_status": d.rdap_status,
                "name_servers": loads_json(d.name_servers_json, []),
                "subdomains": loads_json(d.subdomains_json, []),
                "dns_records": loads_json(d.dns_records_json, {}),
                "historical_dns": loads_json(d.historical_dns_json, {}),
                "emails": loads_json(d.emails_json, []),
                "data_status": d.data_status,
                "created_at": d.created_at.isoformat(),
            }
            for d in dq.order_by(DomainIntel.id.desc()).limit(100).all()
        ],
        "ips": [
            {
                "id": i.id,
                "investigation_id": i.investigation_id,
                "ip_address": i.ip_address,
                "ip_version": i.ip_version,
                "asn": i.asn,
                "asn_org": i.asn_org,
                "bgp_prefix": i.bgp_prefix,
                "country_code": i.country_code,
                "ptr_record": i.ptr_record,
                "is_private": i.is_private,
                "shared_domains": loads_json(i.shared_domains_json, []),
                "data_status": i.data_status,
            }
            for i in iq.order_by(IpIntel.id.desc()).limit(100).all()
        ],
        "certificates": [
            {
                "id": c.id,
                "investigation_id": c.investigation_id,
                "domain": c.domain,
                "sha256_fingerprint": c.sha256_fingerprint,
                "subject": c.subject,
                "issuer": c.issuer,
                "not_before": c.not_before,
                "not_after": c.not_after,
                "san_list": loads_json(c.san_list_json, []),
                "is_self_signed": c.is_self_signed,
                "is_expired": c.is_expired,
                "data_status": c.data_status,
                "error_detail": c.error_detail,
            }
            for c in cq.order_by(SslCert.id.desc()).limit(100).all()
        ],
    }
