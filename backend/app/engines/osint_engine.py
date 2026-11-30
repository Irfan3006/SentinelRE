from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import quote_plus

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.engines.url_infra import query_rdap_and_whois, resolve_dns_records
from app.models.investigation import Investigation
from app.models.osint import OsintFinding
from app.utils.helpers import dumps_json, recalculate_investigation_risk, record_audit, upsert_ioc


def infer_target_type(target: str) -> str:
    t = target.strip()
    if re.fullmatch(r"[A-Fa-f0-9]{64}", t):
        return "sha256"
    if re.fullmatch(r"[A-Fa-f0-9]{32}", t) or re.fullmatch(r"[A-Fa-f0-9]{40}", t):
        return "hash"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", t):
        return "ip"
    if t.startswith(("http://", "https://")):
        return "url"
    if "." in t and " " not in t:
        return "domain"
    return "keyword"


def generate_search_dorks(target: str, target_type: str) -> list[dict[str, str]]:
    """Synthesize categorized analyst OSINT dork queries without bypassing auth or CAPTCHAs."""
    clean = target.strip()
    dorks: list[dict[str, str]] = []

    if target_type == "domain":
        dorks.extend([
            {"category": "Exposed Files & Configs", "engine": "Google", "query": f'site:{clean} ext:env OR ext:log OR ext:bak OR ext:sql OR ext:yml'},
            {"category": "Open Directories", "engine": "Google", "query": f'site:{clean} intitle:"index of"'},
            {"category": "Credential / Login Panels", "engine": "Google", "query": f'site:{clean} inurl:login OR inurl:admin OR inurl:panel'},
            {"category": "Code & Secret Mentions", "engine": "GitHub", "query": f'"{clean}" (password OR token OR api_key OR webhook OR payload)'},
            {"category": "Threat Reports & Pastes", "engine": "Google", "query": f'"{clean}" (site:pastebin.com OR site:github.com OR "IOC" OR "malware")'},
            {"category": "Certificate Transparency", "engine": "crt.sh", "query": f'https://crt.sh/?q=%25.{quote_plus(clean)}'},
        ])
    elif target_type == "ip":
        dorks.extend([
            {"category": "Threat Intelligence Mentions", "engine": "Google", "query": f'"{clean}" (C2 OR beacon OR malware OR ransomware OR abuse)'},
            {"category": "Code / Config Exposure", "engine": "GitHub", "query": f'"{clean}" (connect OR socket OR http OR curl)'},
            {"category": "Public Network Recon", "engine": "BGPView/RDAP", "query": f'https://rdap.org/ip/{quote_plus(clean)}'},
        ])
    elif target_type in {"sha256", "hash"}:
        dorks.extend([
            {"category": "Malware Analysis Writeups", "engine": "Google", "query": f'"{clean}" (YARA OR "threat report" OR analysis OR family)'},
            {"category": "Public Repo References", "engine": "GitHub", "query": f'"{clean}"'},
            {"category": "Abuse.ch MalwareBazaar Web", "engine": "MalwareBazaar", "query": f'https://bazaar.abuse.ch/sample/{quote_plus(clean)}/'},
        ])
    else:
        dorks.extend([
            {"category": "Campaign / IOC Search", "engine": "Google", "query": f'"{clean}" (IOC OR "command and control" OR phishing OR YARA)'},
            {"category": "Public GitHub Intelligence", "engine": "GitHub", "query": f'"{clean}"'},
        ])

    return dorks


def _dedup_hash(source_name: str, indicator_value: str, title: str) -> str:
    raw = f"{source_name}|{indicator_value.lower()}|{title.lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def collect_osint(
    db: Session,
    investigation: Investigation,
    target: str,
    target_type: str = "auto",
    include_crtsh: bool = True,
    include_github: bool = True,
    include_public_feeds: bool = True,
    include_rdap: bool = True,
) -> dict[str, Any]:
    """Collect, deduplicate, score, and attribute OSINT intelligence from strictly public/authorized sources."""
    t_type = infer_target_type(target) if target_type == "auto" else target_type
    clean_target = target.strip()
    dorks = generate_search_dorks(clean_target, t_type)

    candidates: list[dict[str, Any]] = []
    source_statuses: list[dict[str, str]] = []

    # 1. Dork query generation (transparently tagged as generated_query)
    for d in dorks:
        candidates.append({
            "source_name": f"DorkGen ({d['engine']})",
            "source_type": "search_dork_query",
            "indicator_value": clean_target,
            "indicator_type": t_type if t_type in {"domain", "ip", "url"} else "reference",
            "title": f"[{d['category']}] {d['engine']} query",
            "summary": f"Generated analyst reconnaissance query: {d['query']}",
            "source_url": d["query"] if d["query"].startswith("http") else f"https://www.google.com/search?q={quote_plus(d['query'])}",
            "dork_query": d["query"],
            "confidence": 0.5,
            "data_status": "generated_query",
            "raw_evidence": d,
        })

    # 2. Public DNS & RDAP for domain targets
    if t_type == "domain":
        dns_res = resolve_dns_records(clean_target)
        for rtype, vals in dns_res["records"].items():
            if vals:
                candidates.append({
                    "source_name": "Public DNS",
                    "source_type": "dns_intelligence",
                    "indicator_value": vals[0] if rtype in {"A", "AAAA"} else clean_target,
                    "indicator_type": "ip" if rtype in {"A", "AAAA"} else "domain",
                    "title": f"DNS {rtype} Records ({len(vals)})",
                    "summary": ", ".join(vals[:6]),
                    "source_url": "",
                    "dork_query": "",
                    "confidence": 0.92,
                    "data_status": "real_observed",
                    "raw_evidence": {rtype: vals},
                })
        if include_rdap:
            rdap = query_rdap_and_whois(clean_target)
            source_statuses.append({"source": "Public RDAP/WHOIS", "status": rdap["data_status"], "detail": rdap.get("error", "")})
            if rdap["data_status"] == "real_observed":
                candidates.append({
                    "source_name": "Public RDAP",
                    "source_type": "whois_rdap",
                    "indicator_value": clean_target,
                    "indicator_type": "domain",
                    "title": f"RDAP Registration: {rdap.get('registrar') or 'Observed'}",
                    "summary": f"Created: {rdap.get('created') or 'N/A'} | Expires: {rdap.get('expires') or 'N/A'} | Status: {rdap.get('rdap_status')}",
                    "source_url": f"https://rdap.org/domain/{clean_target}",
                    "dork_query": "",
                    "confidence": 0.9,
                    "data_status": "real_observed",
                    "raw_evidence": rdap,
                })

    # 3. Certificate Transparency (crt.sh)
    if include_crtsh and t_type == "domain" and settings.enable_live_network_intel:
        try:
            with httpx.Client(timeout=6.0, headers={"User-Agent": "SentinelRE/1.0"}) as client:
                r = client.get(f"https://crt.sh/?q=%25.{clean_target}&output=json")
                if r.status_code == 200 and isinstance(r.json(), list):
                    entries = r.json()[:25]
                    unique_names = sorted({
                        line.strip().lower().lstrip("*.")
                        for e in entries
                        for line in str(e.get("name_value", "")).splitlines()
                        if line.strip()
                    })
                    source_statuses.append({"source": "crt.sh CT Logs", "status": "real_observed", "detail": f"{len(unique_names)} unique SANs"})
                    for name in unique_names[:15]:
                        candidates.append({
                            "source_name": "crt.sh",
                            "source_type": "certificate_transparency",
                            "indicator_value": name,
                            "indicator_type": "subdomain" if name != clean_target else "domain",
                            "title": f"CT SAN Discovered: {name}",
                            "summary": f"Observed in Certificate Transparency logs for {clean_target}.",
                            "source_url": f"https://crt.sh/?q={quote_plus(name)}",
                            "dork_query": "",
                            "confidence": 0.88,
                            "data_status": "real_observed",
                            "raw_evidence": {"san": name},
                        })
                else:
                    source_statuses.append({"source": "crt.sh CT Logs", "status": "unavailable", "detail": f"HTTP {r.status_code}"})
        except Exception as exc:
            source_statuses.append({"source": "crt.sh CT Logs", "status": "unavailable", "detail": str(exc)})

    # 4. Public GitHub Repository Search API (unauthenticated public search)
    if include_github and settings.enable_live_network_intel:
        try:
            with httpx.Client(timeout=6.0, headers={"User-Agent": "SentinelRE-OSINT/1.0", "Accept": "application/vnd.github+json"}) as client:
                r = client.get("https://api.github.com/search/repositories", params={"q": clean_target, "per_page": 5})
                if r.status_code == 200:
                    items = r.json().get("items", [])
                    source_statuses.append({"source": "GitHub Public API", "status": "real_observed", "detail": f"{len(items)} public repositories matched"})
                    for repo in items:
                        candidates.append({
                            "source_name": "GitHub Public Search",
                            "source_type": "public_code_intelligence",
                            "indicator_value": clean_target,
                            "indicator_type": t_type if t_type in {"domain", "ip", "url"} else "reference",
                            "title": f"GitHub Repo: {repo.get('full_name')}",
                            "summary": (repo.get("description") or "No description")[:300],
                            "source_url": repo.get("html_url", ""),
                            "dork_query": "",
                            "confidence": 0.72,
                            "data_status": "real_observed",
                            "raw_evidence": {"stars": repo.get("stargazers_count"), "updated_at": repo.get("updated_at")},
                        })
                else:
                    source_statuses.append({"source": "GitHub Public API", "status": "unavailable", "detail": f"HTTP {r.status_code} (rate limited or unavailable)"})
        except Exception as exc:
            source_statuses.append({"source": "GitHub Public API", "status": "unavailable", "detail": str(exc)})

    # 5. Publicly Accessible Threat Intelligence Feeds (URLhaus / Feodo Tracker / OpenPhish)
    if include_public_feeds and settings.enable_live_network_intel and settings.enable_osint_feeds:
        feed_defs = [
            ("URLhaus Recent Feed", "https://urlhaus.abuse.ch/downloads/csv_recent/"),
            ("Feodo C2 IP Blocklist", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"),
            ("OpenPhish Community Feed", "https://openphish.com/feed.txt"),
        ]
        with httpx.Client(timeout=7.0, follow_redirects=True, headers={"User-Agent": "SentinelRE-ThreatFeed/1.0"}) as client:
            for fname, furl in feed_defs:
                try:
                    resp = client.get(furl)
                    if resp.status_code == 200:
                        lines = [ln for ln in resp.text.splitlines() if ln and not ln.startswith("#")]
                        matches = [ln for ln in lines if clean_target.lower() in ln.lower()][:10]
                        source_statuses.append({"source": fname, "status": "real_observed", "detail": f"Scanned {len(lines)} feed entries; {len(matches)} matches"})
                        for m in matches:
                            candidates.append({
                                "source_name": fname,
                                "source_type": "public_threat_feed",
                                "indicator_value": clean_target,
                                "indicator_type": t_type if t_type in {"domain", "ip", "url"} else "reference",
                                "title": f"Feed Match in {fname}",
                                "summary": m[:400],
                                "source_url": furl,
                                "dork_query": "",
                                "confidence": 0.95,
                                "data_status": "real_observed",
                                "raw_evidence": {"feed_line": m[:500]},
                            })
                    else:
                        source_statuses.append({"source": fname, "status": "unavailable", "detail": f"HTTP {resp.status_code}"})
                except Exception as exc:
                    source_statuses.append({"source": fname, "status": "unavailable", "detail": str(exc)})

    # 6. Explicit Authorized Dark-Web Boundary Notice (no bypass or unauthorized access)
    source_statuses.append({
        "source": "Dark Web Authorized Gateway",
        "status": "unavailable",
        "detail": "No local authorized Tor/dark-web threat feed gateway configured; platform strictly avoids unauthorized intrusion or paywall/auth bypass.",
    })

    # Deduplicate and persist
    existing_hashes = {
        row[0]
        for row in db.query(OsintFinding.dedup_hash).filter(OsintFinding.investigation_id == investigation.id).all()
    }
    inserted_rows: list[dict[str, Any]] = []
    dedup_skipped = 0

    for c in candidates:
        dh = _dedup_hash(c["source_name"], c["indicator_value"], c["title"])
        if dh in existing_hashes:
            dedup_skipped += 1
            continue
        existing_hashes.add(dh)
        row = OsintFinding(
            investigation_id=investigation.id,
            query_target=clean_target,
            source_name=c["source_name"],
            source_type=c["source_type"],
            indicator_value=c["indicator_value"],
            indicator_type=c["indicator_type"],
            title=c["title"],
            summary=c["summary"],
            source_url=c["source_url"],
            dork_query=c["dork_query"],
            confidence=c["confidence"],
            dedup_hash=dh,
            data_status=c["data_status"],
            raw_evidence_json=dumps_json(c["raw_evidence"]),
        )
        db.add(row)
        db.flush()

        if c["data_status"] == "real_observed" and c["indicator_type"] in {"domain", "subdomain", "ip", "url"}:
            sev = "high" if c["source_type"] == "public_threat_feed" else "informational"
            upsert_ioc(db, investigation.id, c["indicator_type"], c["indicator_value"], severity=sev, confidence=c["confidence"], source_module="osint")

        inserted_rows.append({
            "id": row.id,
            "source_name": row.source_name,
            "source_type": row.source_type,
            "indicator_value": row.indicator_value,
            "indicator_type": row.indicator_type,
            "title": row.title,
            "summary": row.summary,
            "source_url": row.source_url,
            "dork_query": row.dork_query,
            "confidence": row.confidence,
            "data_status": row.data_status,
            "collected_at": row.collected_at.isoformat(),
        })

    recalculate_investigation_risk(db, investigation)
    record_audit(db, "osint_collection", {"target": clean_target, "inserted": len(inserted_rows), "deduplicated": dedup_skipped}, investigation.id)
    db.commit()

    return {
        "investigation_id": investigation.id,
        "target": clean_target,
        "target_type": t_type,
        "inserted_count": len(inserted_rows),
        "dedup_skipped": dedup_skipped,
        "dorks": dorks,
        "source_statuses": source_statuses,
        "findings": inserted_rows,
    }
