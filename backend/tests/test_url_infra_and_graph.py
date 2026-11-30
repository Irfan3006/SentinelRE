from __future__ import annotations

from app.engines import url_infra
from app.utils.helpers import is_safe_public_url


def test_ssrf_guard_blocks_internal_targets():
    ok_loopback, _ = is_safe_public_url("http://127.0.0.1:8000/admin")
    ok_meta, _ = is_safe_public_url("http://169.254.169.254/latest/meta-data/")
    ok_scheme, _ = is_safe_public_url("file:///etc/passwd")
    assert ok_loopback is False
    assert ok_meta is False
    assert ok_scheme is False


def test_bulk_url_correlation_and_vtgraph_pipeline(client, monkeypatch):
    # Deterministic mocked network lookups (real scoring & DB/graph logic)
    monkeypatch.setattr(
        url_infra,
        "resolve_dns_records",
        lambda domain, timeout=3.0: {
            "records": {
                "A": ["198.51.100.10"],
                "AAAA": [],
                "MX": [f"mail.{domain}"],
                "NS": ["ns1.shared-infra.invalid"],
                "TXT": ["v=spf1 -all"],
                "CNAME": [],
                "SOA": [f"ns1.shared-infra.invalid admin.{domain}"],
            },
            "errors": {},
        },
    )
    monkeypatch.setattr(
        url_infra,
        "enumerate_subdomains",
        lambda domain, include_crtsh=True, timeout=4.0: {
            "subdomains": [f"portal.{domain}", f"cdn.{domain}"],
            "sources": {f"portal.{domain}": "crt.sh"},
        },
    )
    monkeypatch.setattr(
        url_infra,
        "query_rdap_and_whois",
        lambda domain, timeout=6.0: {
            "registrar": "Example Registrar LLC",
            "created": "2026-11-20T00:00:00Z",
            "expires": "2027-11-20T00:00:00Z",
            "rdap_status": "active",
            "name_servers": ["ns1.shared-infra.invalid"],
            "emails": ["abuse@shared-infra.invalid"],
            "events": [{"eventAction": "registration", "eventDate": "2026-11-20T00:00:00Z"}],
            "raw": {},
            "data_status": "real_observed",
            "error": "",
        },
    )
    monkeypatch.setattr(
        url_infra,
        "inspect_ip_intel",
        lambda ip_str, timeout=4.0: {
            "ip_address": ip_str,
            "ip_version": 4,
            "asn": "AS64496",
            "asn_org": "TEST-NET-ASN",
            "bgp_prefix": "198.51.100.0/24",
            "country_code": "ZZ",
            "ptr_record": "host.shared-infra.invalid",
            "is_private": False,
            "data_status": "real_observed",
        },
    )
    monkeypatch.setattr(
        url_infra,
        "inspect_tls_certificate",
        lambda hostname, port=443, timeout=5.0: {
            "domain": hostname,
            "sha256_fingerprint": "ab" * 32,
            "subject": f"CN={hostname}",
            "issuer": f"CN={hostname}",
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "san_list": ["alpha.example.com", "beta.example.com"],
            "serial_number": "1234",
            "is_self_signed": True,
            "is_expired": False,
            "data_status": "real_observed",
            "error_detail": "",
        },
    )
    monkeypatch.setattr(
        url_infra,
        "trace_http_redirects",
        lambda url, timeout=6.0, max_hops=8: {
            "final_url": url,
            "http_status": 200,
            "redirect_chain": [{"hop": 1, "url": url, "status_code": 200, "location": "", "server": "nginx"}],
            "headers": {"server": "nginx"},
            "server_header": "nginx",
            "data_status": "real_observed",
            "error_detail": "",
        },
    )
    monkeypatch.setattr(url_infra, "is_safe_public_url", lambda u: (True, "ok"))

    resp = client.post(
        "/api/url-infra/bulk-analyze",
        json={
            "investigation_title": "Campaign Infra Test",
            "urls": ["https://alpha.example.com/login", "https://beta.example.com/verify"],
            "enumerate_subdomains": True,
            "check_http_headers": True,
            "check_tls": True,
            "check_rdap": True,
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["analyzed_count"] == 2
    corr_types = {c["type"] for c in data["correlations"]}
    assert "shared_ip" in corr_types
    assert "shared_tls_cert" in corr_types

    inv_id = data["investigation_id"]
    graph_resp = client.get(f"/api/graph/{inv_id}")
    assert graph_resp.status_code == 200
    g = graph_resp.json()
    assert g["node_count"] >= 6
    assert g["edge_count"] >= 5

    gml_resp = client.get(f"/api/graph/{inv_id}/export?fmt=graphml")
    assert gml_resp.status_code == 200
    assert "<graphml" in gml_resp.text
