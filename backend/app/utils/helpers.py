from __future__ import annotations

import ipaddress
import json
import secrets
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.config import settings
from app.models.investigation import AuditLog, IOC, Investigation


SEVERITY_ORDER = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}

SEVERITY_SCORES = {
    "critical": 95.0,
    "high": 75.0,
    "medium": 50.0,
    "low": 25.0,
    "informational": 10.0,
}


def dumps_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, default=str)


def loads_json(raw: str | None, default: Any = None) -> Any:
    if not raw:
        return {} if default is None else default
    try:
        return json.loads(raw)
    except Exception:
        return {} if default is None else default


def generate_case_code() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    suffix = secrets.token_hex(2).upper()
    return f"SRE-{stamp}-{suffix}"


def max_severity(*severities: str) -> str:
    best = "informational"
    best_rank = 1
    for sev in severities:
        s = (sev or "informational").lower()
        rank = SEVERITY_ORDER.get(s, 1)
        if rank > best_rank:
            best = s
            best_rank = rank
    return best


def normalize_ioc(ioc_type: str, value: str) -> str:
    val = value.strip()
    if ioc_type in {"domain", "subdomain", "email", "sha256", "sha1", "md5", "asn"}:
        return val.lower()
    if ioc_type == "url":
        return val.rstrip("/")
    return val


def is_safe_public_url(raw_url: str) -> tuple[bool, str]:
    """Validate HTTP(S) URL and block SSRF targets such as loopback/private/link-local IPs."""
    try:
        parsed = urlparse(raw_url.strip())
    except Exception:
        return False, "Malformed URL"

    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"Unsupported scheme: {parsed.scheme}"
    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname"

    lowered = hostname.lower()
    if lowered in {"localhost", "metadata.google.internal"}:
        if not settings.allow_private_fetch_targets:
            return False, f"Blocked restricted hostname: {hostname}"

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if _is_restricted_ip(ip_obj):
            return False, f"Blocked restricted IP address: {hostname}"
        return True, "ok"
    except ValueError:
        pass

    # DNS resolution check to prevent SSRF to internal networks
    if not settings.allow_private_fetch_targets:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
            for info in infos:
                addr = info[4][0]
                ip_obj = ipaddress.ip_address(addr.split("%")[0])
                if _is_restricted_ip(ip_obj):
                    return False, f"Hostname resolves to restricted address: {addr}"
        except socket.gaierror:
            # Allow downstream DNS/URL engine to record NXDOMAIN/unavailable explicitly
            return True, "unresolved"
        except Exception as exc:
            return False, f"Resolution validation error: {exc}"

    return True, "ok"


def _is_restricted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if str(ip_obj) == "169.254.169.254":
        return True
    if settings.allow_private_fetch_targets:
        return False
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def record_audit(
    db: Session,
    action: str,
    details: dict[str, Any],
    investigation_id: int | None = None,
    actor: str = "local-analyst",
) -> None:
    log = AuditLog(
        investigation_id=investigation_id,
        actor=actor,
        action=action,
        details_json=dumps_json(details),
    )
    db.add(log)


def upsert_ioc(
    db: Session,
    investigation_id: int,
    ioc_type: str,
    value: str,
    severity: str = "medium",
    confidence: float = 0.75,
    source_module: str = "unknown",
    tags: list[str] | None = None,
) -> IOC:
    norm = normalize_ioc(ioc_type, value)
    existing = (
        db.query(IOC)
        .filter(
            IOC.investigation_id == investigation_id,
            IOC.ioc_type == ioc_type,
            IOC.normalized_value == norm,
        )
        .first()
    )
    if existing:
        existing.severity = max_severity(existing.severity, severity)
        existing.confidence = max(existing.confidence, confidence)
        merged_tags = sorted(set(loads_json(existing.tags_json, [])) | set(tags or []))
        existing.tags_json = dumps_json(merged_tags)
        return existing

    ioc = IOC(
        investigation_id=investigation_id,
        ioc_type=ioc_type,
        value=value[:1024],
        normalized_value=norm[:1024],
        severity=severity,
        confidence=confidence,
        source_module=source_module,
        tags_json=dumps_json(sorted(set(tags or []))),
    )
    db.add(ioc)
    return ioc


def recalculate_investigation_risk(db: Session, investigation: Investigation) -> None:
    """Recompute aggregate risk score and overall severity from observed findings."""
    findings = investigation.findings
    url_risks = [u.reputation_score for u in investigation.url_analyses]
    file_risks = [f.risk_score for f in investigation.file_samples]
    src_sevs = [s.severity for s in investigation.source_findings]

    all_sevs = [f.severity for f in findings] + src_sevs + [u.risk_level for u in investigation.url_analyses] + [fs.severity for fs in investigation.file_samples]
    highest = max_severity(*all_sevs) if all_sevs else "informational"

    candidate_scores = [SEVERITY_SCORES.get(f.severity, 10.0) * max(0.4, f.confidence) for f in findings]
    candidate_scores.extend(url_risks)
    candidate_scores.extend(file_risks)
    candidate_scores.extend([SEVERITY_SCORES.get(s, 10.0) * 0.8 for s in src_sevs])

    if candidate_scores:
        top_scores = sorted(candidate_scores, reverse=True)[:5]
        agg = min(100.0, round(sum(top_scores) / len(top_scores) + min(15.0, len(candidate_scores) * 0.6), 1))
    else:
        agg = 0.0

    investigation.risk_score = agg
    investigation.severity = highest
    investigation.updated_at = datetime.now(timezone.utc)
