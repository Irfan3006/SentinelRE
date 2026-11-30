from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import dns.reversename
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from sqlalchemy.orm import Session

from app.config import settings
from app.models.infrastructure import DomainIntel, IpIntel, SslCert, UrlAnalysis
from app.models.investigation import Finding, Investigation
from app.utils.helpers import (
    dumps_json,
    is_safe_public_url,
    loads_json,
    max_severity,
    recalculate_investigation_risk,
    record_audit,
    upsert_ioc,
)

try:
    import whois as python_whois  # type: ignore
except Exception:
    python_whois = None


DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")
SUBDOMAIN_WORDLIST = (
    "www", "mail", "mx", "ns1", "ns2", "api", "cdn", "app", "portal",
    "login", "auth", "vpn", "admin", "dev", "staging", "files", "dl", "update",
)
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov",
    "work", "buzz", "rest", "icu", "cam", "cyou", "sbs",
}
SUSPICIOUS_URL_KEYWORDS = (
    "login", "verify", "update", "wallet", "secure", "account", "signin",
    "payload", "gate", "panel", "cmd", "powershell", "exe", "bin", "shell",
)


def normalize_target_url(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    return cleaned


def extract_registrable_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common 2-level ccTLDs (co.uk, com.au, co.id, etc.)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "net", "org", "gov", "edu", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_dns_records(domain: str, timeout: float = 3.0) -> dict[str, Any]:
    """Query A, AAAA, MX, NS, TXT, CNAME, SOA records cleanly using dnspython."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    records: dict[str, list[str]] = {rtype: [] for rtype in DNS_RECORD_TYPES}
    errors: dict[str, str] = {}

    for rtype in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = sorted({str(rdata).rstrip(".") for rdata in answers})
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            records[rtype] = []
        except dns.exception.DNSException as exc:
            errors[rtype] = str(exc)

    return {"records": records, "errors": errors}


def enumerate_subdomains(domain: str, include_crtsh: bool = True, timeout: float = 4.0) -> dict[str, Any]:
    """Discover subdomains via Certificate Transparency (crt.sh) and common DNS probes."""
    found: set[str] = set()
    sources: dict[str, str] = {}

    if include_crtsh and settings.enable_live_network_intel:
        try:
            with httpx.Client(timeout=timeout, headers={"User-Agent": "SentinelRE/1.0"}) as client:
                resp = client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, list):
                        for entry in data[:250]:
                            name_val = str(entry.get("name_value", ""))
                            for line in name_val.splitlines():
                                candidate = line.strip().lower().lstrip("*.")
                                if candidate.endswith(domain) and candidate != domain and " " not in candidate:
                                    found.add(candidate)
                                    sources[candidate] = "crt.sh"
        except Exception:
            pass

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 1.5
    resolver.timeout = 1.5
    for prefix in SUBDOMAIN_WORDLIST:
        sub = f"{prefix}.{domain}"
        if sub in found:
            continue
        try:
            ans = resolver.resolve(sub, "A")
            if ans:
                found.add(sub)
                sources[sub] = "dns_probe"
        except Exception:
            continue

    return {"subdomains": sorted(found), "sources": sources}


def query_rdap_and_whois(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    """Lookup domain registration via public RDAP, with python-whois fallback."""
    result: dict[str, Any] = {
        "registrar": "",
        "created": "",
        "expires": "",
        "rdap_status": "unavailable",
        "name_servers": [],
        "emails": [],
        "events": [],
        "raw": {},
        "data_status": "unavailable",
        "error": "",
    }
    if not settings.enable_live_network_intel:
        result["error"] = "Live network intelligence disabled in settings."
        return result

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "SentinelRE/1.0"}) as client:
            resp = client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code == 200:
                data = resp.json()
                result["rdap_status"] = ",".join(data.get("status", [])) or "active"
                result["name_servers"] = [
                    ns.get("ldhName", "").lower() for ns in data.get("nameservers", []) if ns.get("ldhName")
                ]
                events = data.get("events", [])
                result["events"] = events
                for ev in events:
                    action = (ev.get("eventAction") or "").lower()
                    dt = ev.get("eventDate", "")
                    if action == "registration" and not result["created"]:
                        result["created"] = dt
                    elif action == "expiration" and not result["expires"]:
                        result["expires"] = dt
                # Extract registrar & emails from vCard entities
                emails: set[str] = set()
                for entity in data.get("entities", []):
                    roles = [r.lower() for r in entity.get("roles", [])]
                    vcard = entity.get("vcardArray", [])
                    if isinstance(vcard, list) and len(vcard) == 2:
                        for item in vcard[1]:
                            if isinstance(item, list) and len(item) >= 4:
                                if item[0] == "fn" and "registrar" in roles and not result["registrar"]:
                                    result["registrar"] = str(item[3])
                                if item[0] == "email":
                                    emails.add(str(item[3]).lower())
                result["emails"] = sorted(emails)
                result["raw"] = {"rdap_handle": data.get("handle", ""), "ldhName": data.get("ldhName", domain)}
                result["data_status"] = "real_observed"
                return result
            result["error"] = f"RDAP HTTP {resp.status_code}"
    except Exception as exc:
        result["error"] = f"RDAP error: {exc}"

    if python_whois is not None:
        try:
            w = python_whois.whois(domain)
            if w and (w.domain_name or w.registrar):
                created = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                expires = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
                result["registrar"] = str(w.registrar or "")
                result["created"] = created.isoformat() if hasattr(created, "isoformat") else str(created or "")
                result["expires"] = expires.isoformat() if hasattr(expires, "isoformat") else str(expires or "")
                result["name_servers"] = sorted({str(n).lower() for n in (w.name_servers or [])})
                raw_emails = w.emails if isinstance(w.emails, list) else ([w.emails] if w.emails else [])
                result["emails"] = sorted({str(e).lower() for e in raw_emails if e})
                result["rdap_status"] = "whois_fallback"
                result["data_status"] = "real_observed"
                result["error"] = ""
        except Exception as exc:
            result["error"] = f"{result['error']}; WHOIS fallback failed: {exc}"

    return result


def inspect_ip_intel(ip_str: str, timeout: float = 4.0) -> dict[str, Any]:
    """Resolve ASN, BGP prefix, country, and reverse PTR using Team Cymru DNS + RDAP."""
    ip_obj = ipaddress.ip_address(ip_str)
    info: dict[str, Any] = {
        "ip_address": ip_str,
        "ip_version": ip_obj.version,
        "asn": "",
        "asn_org": "",
        "bgp_prefix": "",
        "country_code": "",
        "ptr_record": "",
        "is_private": ip_obj.is_private or ip_obj.is_loopback,
        "data_status": "real_observed",
    }
    if info["is_private"]:
        info["asn_org"] = "Private / Local Network"
        return info

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    # Reverse PTR
    try:
        rev_name = dns.reversename.from_address(ip_str)
        ptr_ans = resolver.resolve(rev_name, "PTR")
        info["ptr_record"] = str(ptr_ans[0]).rstrip(".")
    except Exception:
        pass

    # Team Cymru ASN lookup (IPv4)
    if ip_obj.version == 4 and settings.enable_live_network_intel:
        octets = ".".join(reversed(ip_str.split(".")))
        try:
            ans = resolver.resolve(f"{octets}.origin.asn.cymru.com", "TXT")
            txt = str(ans[0]).strip('"')
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 3:
                asn_num = parts[0].split()[0]
                info["asn"] = f"AS{asn_num}"
                info["bgp_prefix"] = parts[1]
                info["country_code"] = parts[2]
                try:
                    org_ans = resolver.resolve(f"AS{asn_num}.asn.cymru.com", "TXT")
                    org_parts = [p.strip() for p in str(org_ans[0]).strip('"').split("|")]
                    if len(org_parts) >= 5:
                        info["asn_org"] = org_parts[4]
                except Exception:
                    pass
        except Exception:
            pass

    # Fallback RDAP IP query if ASN org still empty
    if not info["asn_org"] and settings.enable_live_network_intel:
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "SentinelRE/1.0"}) as client:
                r = client.get(f"https://rdap.org/ip/{ip_str}")
                if r.status_code == 200:
                    d = r.json()
                    info["asn_org"] = d.get("name", "") or info["asn_org"]
                    info["country_code"] = d.get("country", "") or info["country_code"]
        except Exception:
            pass

    if not info["asn"] and not info["asn_org"] and not info["ptr_record"]:
        info["data_status"] = "unavailable"
    return info


def inspect_tls_certificate(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    """Perform TLS handshake and parse X.509 certificate metadata without executing remote content."""
    cert_data: dict[str, Any] = {
        "domain": hostname,
        "sha256_fingerprint": "",
        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "san_list": [],
        "serial_number": "",
        "is_self_signed": False,
        "is_expired": False,
        "data_status": "unavailable",
        "error_detail": "",
    }
    if not settings.enable_live_network_intel:
        cert_data["error_detail"] = "Live network intelligence disabled."
        return cert_data

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_bytes = ssock.getpeercert(binary_form=True)
                if not der_bytes:
                    cert_data["error_detail"] = "No peer certificate returned"
                    return cert_data
                cert = x509.load_der_x509_certificate(der_bytes)
                cert_data["sha256_fingerprint"] = cert.fingerprint(hashes.SHA256()).hex()
                cert_data["subject"] = cert.subject.rfc4514_string()
                cert_data["issuer"] = cert.issuer.rfc4514_string()
                cert_data["not_before"] = cert.not_valid_before_utc.isoformat()
                cert_data["not_after"] = cert.not_valid_after_utc.isoformat()
                cert_data["serial_number"] = format(cert.serial_number, "x")
                cert_data["is_self_signed"] = cert.subject == cert.issuer
                cert_data["is_expired"] = cert.not_valid_after_utc < datetime.now(timezone.utc)
                try:
                    san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    cert_data["san_list"] = san_ext.value.get_values_for_type(x509.DNSName)
                except x509.ExtensionNotFound:
                    cert_data["san_list"] = []
                cert_data["data_status"] = "real_observed"
    except Exception as exc:
        cert_data["error_detail"] = str(exc)

    return cert_data


def trace_http_redirects(url: str, timeout: float = 6.0, max_hops: int = 8) -> dict[str, Any]:
    """Trace HTTP response headers and redirect hops safely with SSRF checks on every hop."""
    result: dict[str, Any] = {
        "final_url": url,
        "http_status": None,
        "redirect_chain": [],
        "headers": {},
        "server_header": "",
        "data_status": "unavailable",
        "error_detail": "",
    }
    if not settings.enable_live_network_intel:
        result["error_detail"] = "Live network intelligence disabled."
        return result

    current = url
    visited: set[str] = set()
    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": "SentinelRE-Inspector/1.0"},
        ) as client:
            for hop_idx in range(max_hops):
                safe, reason = is_safe_public_url(current)
                if not safe:
                    result["error_detail"] = f"Redirect blocked by SSRF policy: {reason}"
                    result["data_status"] = "blocked_ssrf"
                    return result
                if current in visited:
                    result["error_detail"] = "Redirect loop detected"
                    break
                visited.add(current)

                resp = client.get(current)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                result["redirect_chain"].append({
                    "hop": hop_idx + 1,
                    "url": current,
                    "status_code": resp.status_code,
                    "location": hdrs.get("location", ""),
                    "server": hdrs.get("server", ""),
                })
                result["final_url"] = str(resp.url)
                result["http_status"] = resp.status_code
                result["headers"] = hdrs
                result["server_header"] = hdrs.get("server", "")
                result["data_status"] = "real_observed"

                if resp.status_code in {301, 302, 303, 307, 308} and hdrs.get("location"):
                    next_url = str(resp.url.join(hdrs["location"]))
                    current = next_url
                    continue
                break
    except Exception as exc:
        result["error_detail"] = str(exc)

    return result


def score_url_risk(
    normalized_url: str,
    domain: str,
    port: int,
    redirect_chain: list[dict[str, Any]],
    headers: dict[str, str],
    tls_info: dict[str, Any] | None,
    domain_info: dict[str, Any] | None,
) -> tuple[float, str, list[dict[str, str]]]:
    """Compute transparent deterministic reputation indicators without fabricating external scores."""
    score = 0.0
    indicators: list[dict[str, str]] = []
    parsed = urlparse(normalized_url)

    # 1. IP literal in URL
    try:
        ipaddress.ip_address(domain)
        score += 28.0
        indicators.append({"code": "IP_LITERAL_URL", "severity": "high", "detail": f"URL uses raw IP host ({domain}) instead of domain."})
    except ValueError:
        pass

    # 2. Punycode / IDN homograph indicator
    if "xn--" in domain.lower():
        score += 22.0
        indicators.append({"code": "PUNYCODE_IDN", "severity": "high", "detail": "Internationalized punycode domain (potential homograph)." })

    # 3. Suspicious TLD
    tld = domain.lower().rsplit(".", 1)[-1] if "." in domain else ""
    if tld in SUSPICIOUS_TLDS:
        score += 18.0
        indicators.append({"code": "HIGH_ABUSE_TLD", "severity": "medium", "detail": f"Domain uses frequently abused TLD '.{tld}'."})

    # 4. Unencrypted HTTP or non-standard port
    if parsed.scheme == "http":
        score += 12.0
        indicators.append({"code": "PLAINTEXT_HTTP", "severity": "low", "detail": "Target uses unencrypted HTTP scheme."})
    if port not in {80, 443}:
        score += 15.0
        indicators.append({"code": "NON_STANDARD_PORT", "severity": "medium", "detail": f"Non-standard web port {port}."})

    # 5. Excessive subdomain depth
    if domain.count(".") >= 3:
        score += 12.0
        indicators.append({"code": "DEEP_SUBDOMAIN", "severity": "medium", "detail": f"Excessive subdomain nesting ({domain})."})

    # 6. Suspicious lure / payload keywords in path/query
    lower_path = f"{parsed.path}?{parsed.query}".lower()
    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in lower_path]
    if matched_kw:
        score += min(24.0, 8.0 * len(matched_kw))
        indicators.append({"code": "SUSPICIOUS_URL_TOKENS", "severity": "medium", "detail": f"URL path/query contains high-risk keywords: {', '.join(matched_kw[:5])}."})

    # 7. Cross-domain redirect chain
    if len(redirect_chain) > 1:
        hosts = {urlparse(h["url"]).hostname for h in redirect_chain if h.get("url")}
        if len(hosts) > 1:
            score += 20.0
            indicators.append({"code": "CROSS_DOMAIN_REDIRECT", "severity": "medium", "detail": f"Redirect chain crosses {len(hosts)} distinct hosts."})

    # 8. TLS posture
    if tls_info and tls_info.get("data_status") == "real_observed":
        if tls_info.get("is_self_signed"):
            score += 25.0
            indicators.append({"code": "SELF_SIGNED_CERT", "severity": "high", "detail": "TLS certificate is self-signed."})
        if tls_info.get("is_expired"):
            score += 22.0
            indicators.append({"code": "EXPIRED_TLS_CERT", "severity": "high", "detail": "TLS certificate is expired."})

    # 9. Newly registered domain (< 30 days)
    if domain_info and domain_info.get("created"):
        try:
            created_dt = datetime.fromisoformat(str(domain_info["created"]).replace("Z", "+00:00"))
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - created_dt).days
            if 0 <= age_days <= 30:
                score += 26.0
                indicators.append({"code": "NEWLY_REGISTERED_DOMAIN", "severity": "high", "detail": f"Domain registered recently ({age_days} days ago)."})
        except Exception:
            pass

    # 10. Missing key security headers (informational/low)
    if headers:
        missing_sec = [h for h in ("strict-transport-security", "content-security-policy", "x-frame-options") if h not in headers]
        if len(missing_sec) == 3:
            score += 6.0
            indicators.append({"code": "MISSING_SECURITY_HEADERS", "severity": "low", "detail": "Response omits HSTS, CSP, and X-Frame-Options."})

    score = min(100.0, round(score, 1))
    if score >= 75:
        risk = "critical"
    elif score >= 50:
        risk = "high"
    elif score >= 25:
        risk = "medium"
    elif score >= 10:
        risk = "low"
    else:
        risk = "informational"

    return score, risk, indicators


def analyze_bulk_urls(
    db: Session,
    investigation: Investigation,
    urls: list[str],
    enumerate_subs: bool = True,
    check_http: bool = True,
    check_tls: bool = True,
    check_rdap: bool = True,
) -> dict[str, Any]:
    """Run interconnected bulk URL, DNS, RDAP, IP/ASN, TLS, and cross-target correlation."""
    from app.engines.graph_engine import ingest_infrastructure_into_graph

    seen_domains: dict[str, dict[str, Any]] = {}
    seen_ips: dict[str, dict[str, Any]] = {}
    analyzed_urls: list[dict[str, Any]] = []
    ip_to_domains: defaultdict[str, set[str]] = defaultdict(set)
    asn_to_domains: defaultdict[str, set[str]] = defaultdict(set)
    cert_to_domains: defaultdict[str, set[str]] = defaultdict(set)

    for raw in urls:
        norm_url = normalize_target_url(raw)
        if not norm_url:
            continue
        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        safe, safe_reason = is_safe_public_url(norm_url)
        if not safe:
            ua = UrlAnalysis(
                investigation_id=investigation.id,
                original_url=raw,
                normalized_url=norm_url,
                scheme=parsed.scheme,
                domain=host,
                port=port,
                path=parsed.path or "/",
                risk_level="medium",
                reputation_score=35.0,
                indicators_json=dumps_json([{"code": "BLOCKED_TARGET", "severity": "medium", "detail": safe_reason}]),
                data_status="blocked_ssrf",
                error_detail=safe_reason,
            )
            db.add(ua)
            db.flush()
            analyzed_urls.append({"id": ua.id, "url": norm_url, "domain": host, "status": "blocked_ssrf", "error": safe_reason})
            continue

        reg_domain = extract_registrable_domain(host)

        # Domain Intelligence (cached per domain in bulk batch)
        is_ip_literal = False
        try:
            ipaddress.ip_address(host)
            is_ip_literal = True
        except ValueError:
            pass

        domain_data: dict[str, Any] | None = None
        if not is_ip_literal:
            if host not in seen_domains:
                dns_res = resolve_dns_records(host)
                subs_res = enumerate_subdomains(reg_domain, include_crtsh=check_rdap) if enumerate_subs else {"subdomains": [], "sources": {}}
                rdap_res = query_rdap_and_whois(reg_domain) if check_rdap else {"data_status": "unavailable", "error": "Skipped by request"}
                historical_dns = {
                    "status": "ct_and_rdap_timeline_only",
                    "rdap_events": rdap_res.get("events", []),
                    "note": "Passive historical DNS feed not configured locally; showing RDAP lifecycle events.",
                }
                di = DomainIntel(
                    investigation_id=investigation.id,
                    domain=host,
                    registrar=rdap_res.get("registrar", ""),
                    whois_created=rdap_res.get("created", ""),
                    whois_expires=rdap_res.get("expires", ""),
                    rdap_status=rdap_res.get("rdap_status", "unavailable"),
                    name_servers_json=dumps_json(rdap_res.get("name_servers", [])),
                    subdomains_json=dumps_json(subs_res["subdomains"]),
                    dns_records_json=dumps_json(dns_res["records"]),
                    whois_raw_json=dumps_json(rdap_res.get("raw", {})),
                    historical_dns_json=dumps_json(historical_dns),
                    emails_json=dumps_json(rdap_res.get("emails", [])),
                    data_status="real_observed" if any(dns_res["records"].values()) or rdap_res.get("data_status") == "real_observed" else "unavailable",
                )
                db.add(di)
                db.flush()
                domain_data = {
                    "model_id": di.id,
                    "domain": host,
                    "registrable_domain": reg_domain,
                    "records": dns_res["records"],
                    "subdomains": subs_res["subdomains"],
                    "registrar": rdap_res.get("registrar", ""),
                    "created": rdap_res.get("created", ""),
                    "expires": rdap_res.get("expires", ""),
                    "name_servers": rdap_res.get("name_servers", []),
                    "emails": rdap_res.get("emails", []),
                }
                seen_domains[host] = domain_data
                upsert_ioc(db, investigation.id, "domain", host, severity="informational", confidence=0.9, source_module="url_infra")
                for sub in subs_res["subdomains"][:30]:
                    upsert_ioc(db, investigation.id, "subdomain", sub, severity="informational", confidence=0.8, source_module="url_infra")
                for em in rdap_res.get("emails", []):
                    upsert_ioc(db, investigation.id, "email", em, severity="low", confidence=0.75, source_module="url_infra")
            else:
                domain_data = seen_domains[host]

        # IP & ASN Intelligence
        resolved_ips = [host] if is_ip_literal else (domain_data["records"].get("A", []) + domain_data["records"].get("AAAA", [])) if domain_data else []
        for ip_addr in resolved_ips[:8]:
            ip_to_domains[ip_addr].add(host)
            if ip_addr not in seen_ips:
                ip_info = inspect_ip_intel(ip_addr)
                ip_row = IpIntel(
                    investigation_id=investigation.id,
                    ip_address=ip_addr,
                    ip_version=ip_info["ip_version"],
                    asn=ip_info["asn"],
                    asn_org=ip_info["asn_org"],
                    bgp_prefix=ip_info["bgp_prefix"],
                    country_code=ip_info["country_code"],
                    ptr_record=ip_info["ptr_record"],
                    is_private=ip_info["is_private"],
                    shared_domains_json=dumps_json([host]),
                    data_status=ip_info["data_status"],
                )
                db.add(ip_row)
                db.flush()
                ip_info["model_id"] = ip_row.id
                seen_ips[ip_addr] = ip_info
                upsert_ioc(db, investigation.id, "ip", ip_addr, severity="informational", confidence=0.9, source_module="url_infra")
            if seen_ips[ip_addr].get("asn"):
                asn_to_domains[seen_ips[ip_addr]["asn"]].add(host)

        # SSL/TLS inspection
        tls_info: dict[str, Any] | None = None
        tls_cert_id: int | None = None
        if check_tls and (parsed.scheme == "https" or port == 443):
            tls_info = inspect_tls_certificate(host, port)
            cert_row = SslCert(
                investigation_id=investigation.id,
                domain=host,
                sha256_fingerprint=tls_info["sha256_fingerprint"],
                subject=tls_info["subject"],
                issuer=tls_info["issuer"],
                not_before=tls_info["not_before"],
                not_after=tls_info["not_after"],
                san_list_json=dumps_json(tls_info["san_list"]),
                serial_number=tls_info["serial_number"],
                is_self_signed=tls_info["is_self_signed"],
                is_expired=tls_info["is_expired"],
                data_status=tls_info["data_status"],
                error_detail=tls_info["error_detail"],
            )
            db.add(cert_row)
            db.flush()
            tls_cert_id = cert_row.id
            if tls_info["sha256_fingerprint"]:
                cert_to_domains[tls_info["sha256_fingerprint"]].add(host)
                upsert_ioc(db, investigation.id, "cert_sha256", tls_info["sha256_fingerprint"], severity="informational", confidence=0.95, source_module="url_infra")

        # HTTP Headers & Redirect Chain
        http_info = trace_http_redirects(norm_url) if check_http else {"final_url": norm_url, "http_status": None, "redirect_chain": [], "headers": {}, "server_header": "", "data_status": "unavailable", "error_detail": "Skipped"}

        rep_score, risk_lvl, indicators = score_url_risk(
            normalized_url=norm_url,
            domain=host,
            port=port,
            redirect_chain=http_info["redirect_chain"],
            headers=http_info["headers"],
            tls_info=tls_info,
            domain_info=domain_data,
        )

        ua = UrlAnalysis(
            investigation_id=investigation.id,
            original_url=raw,
            normalized_url=norm_url,
            scheme=parsed.scheme,
            domain=host,
            port=port,
            path=parsed.path or "/",
            final_url=http_info["final_url"],
            http_status=http_info["http_status"],
            redirect_chain_json=dumps_json(http_info["redirect_chain"]),
            headers_json=dumps_json(http_info["headers"]),
            server_header=http_info["server_header"],
            tls_cert_id=tls_cert_id,
            reputation_score=rep_score,
            risk_level=risk_lvl,
            indicators_json=dumps_json(indicators),
            data_status=http_info["data_status"] if http_info["data_status"] != "unavailable" else ("real_observed" if domain_data else "unavailable"),
            error_detail=http_info["error_detail"],
        )
        db.add(ua)
        db.flush()

        upsert_ioc(db, investigation.id, "url", norm_url, severity=risk_lvl, confidence=0.85, source_module="url_infra", tags=[i["code"] for i in indicators])

        for ind in indicators:
            if ind["severity"] in {"critical", "high", "medium"}:
                db.add(Finding(
                    investigation_id=investigation.id,
                    module="url_infra",
                    category=ind["code"],
                    title=f"{ind['code']} on {host}",
                    severity=ind["severity"],
                    confidence=0.85,
                    description=ind["detail"],
                    evidence_ref=norm_url,
                    remediation="Inspect target infrastructure, block suspicious domains/IPs at egress proxy if unauthorized, and verify certificate trust.",
                    data_status="real_observed",
                ))

        analyzed_urls.append({
            "id": ua.id,
            "url": norm_url,
            "domain": host,
            "http_status": http_info["http_status"],
            "reputation_score": rep_score,
            "risk_level": risk_lvl,
            "indicators": indicators,
            "ips": resolved_ips,
            "data_status": ua.data_status,
        })

    # Cross-target infrastructure correlation
    correlations: list[dict[str, Any]] = []
    for ip_addr, doms in ip_to_domains.items():
        if len(doms) > 1:
            sorted_doms = sorted(doms)
            correlations.append({"type": "shared_ip", "indicator": ip_addr, "targets": sorted_doms})
            db.add(Finding(
                investigation_id=investigation.id,
                module="url_infra",
                category="SHARED_IP_INFRASTRUCTURE",
                title=f"Multiple targets resolve to shared IP {ip_addr}",
                severity="medium",
                confidence=0.9,
                description=f"Targets {', '.join(sorted_doms)} share IP infrastructure {ip_addr}.",
                evidence_ref=ip_addr,
                remediation="Assess whether co-hosted targets belong to a shared campaign, reverse proxy, or bullet-proof hosting cluster.",
                data_status="real_observed",
            ))
            ip_rec = db.query(IpIntel).filter(IpIntel.investigation_id == investigation.id, IpIntel.ip_address == ip_addr).first()
            if ip_rec:
                ip_rec.shared_domains_json = dumps_json(sorted_doms)

    for asn, doms in asn_to_domains.items():
        if len(doms) > 1:
            correlations.append({"type": "shared_asn", "indicator": asn, "targets": sorted(doms)})

    for fp, doms in cert_to_domains.items():
        if len(doms) > 1:
            sorted_doms = sorted(doms)
            correlations.append({"type": "shared_tls_cert", "indicator": fp, "targets": sorted_doms})
            db.add(Finding(
                investigation_id=investigation.id,
                module="url_infra",
                category="SHARED_TLS_CERTIFICATE",
                title=f"Targets share identical TLS certificate ({fp[:16]}...)",
                severity="high",
                confidence=0.92,
                description=f"Distinct hosts {', '.join(sorted_doms)} present identical X.509 certificate fingerprint {fp}.",
                evidence_ref=fp,
                remediation="Investigate shared infrastructure operators and inspect SAN entries.",
                data_status="real_observed",
            ))

    # Populate VTGraph automatically
    ingest_infrastructure_into_graph(db, investigation.id)
    recalculate_investigation_risk(db, investigation)
    record_audit(db, "bulk_url_analysis", {"url_count": len(analyzed_urls), "correlations": len(correlations)}, investigation.id)
    db.commit()

    return {
        "investigation_id": investigation.id,
        "case_code": investigation.case_code,
        "analyzed_count": len(analyzed_urls),
        "urls": analyzed_urls,
        "domains": list(seen_domains.values()),
        "ips": list(seen_ips.values()),
        "correlations": correlations,
    }
