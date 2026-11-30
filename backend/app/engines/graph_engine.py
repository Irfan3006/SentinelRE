from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.models.analysis import FileSample
from app.models.infrastructure import DomainIntel, GraphEdge, GraphNode, IpIntel, SslCert, UrlAnalysis
from app.models.investigation import IOC
from app.models.osint import OsintFinding
from app.utils.helpers import dumps_json, loads_json, max_severity, record_audit


def upsert_graph_node(
    db: Session,
    investigation_id: int,
    node_key: str,
    node_type: str,
    label: str,
    severity: str = "informational",
    risk_score: float = 0.0,
    metadata: dict[str, Any] | None = None,
) -> GraphNode:
    existing = (
        db.query(GraphNode)
        .filter(GraphNode.investigation_id == investigation_id, GraphNode.node_key == node_key)
        .first()
    )
    if existing:
        existing.severity = max_severity(existing.severity, severity)
        existing.risk_score = max(existing.risk_score, risk_score)
        if metadata:
            merged = {**loads_json(existing.metadata_json, {}), **metadata}
            existing.metadata_json = dumps_json(merged)
        return existing

    node = GraphNode(
        investigation_id=investigation_id,
        node_key=node_key[:512],
        node_type=node_type,
        label=label[:512],
        severity=severity,
        risk_score=risk_score,
        metadata_json=dumps_json(metadata or {}),
    )
    db.add(node)
    db.flush()
    return node


def upsert_graph_edge(
    db: Session,
    investigation_id: int,
    source_key: str,
    target_key: str,
    relationship_type: str,
    weight: float = 1.0,
    metadata: dict[str, Any] | None = None,
) -> GraphEdge:
    existing = (
        db.query(GraphEdge)
        .filter(
            GraphEdge.investigation_id == investigation_id,
            GraphEdge.source_key == source_key,
            GraphEdge.target_key == target_key,
            GraphEdge.relationship_type == relationship_type,
        )
        .first()
    )
    if existing:
        return existing

    edge = GraphEdge(
        investigation_id=investigation_id,
        source_key=source_key[:512],
        target_key=target_key[:512],
        relationship_type=relationship_type,
        weight=weight,
        metadata_json=dumps_json(metadata or {}),
    )
    db.add(edge)
    db.flush()
    return edge


def ingest_infrastructure_into_graph(db: Session, investigation_id: int) -> None:
    """Project all URLs, Domains, DNS records, IPs, ASNs, Certs, Files, OSINT, and IOCs into VTGraph."""
    url_rows = db.query(UrlAnalysis).filter(UrlAnalysis.investigation_id == investigation_id).all()
    for u in url_rows:
        u_key = f"url:{u.normalized_url}"
        d_key = f"domain:{u.domain}"
        upsert_graph_node(db, investigation_id, u_key, "url", u.normalized_url, u.risk_level, u.reputation_score, {"http_status": u.http_status, "server": u.server_header})
        upsert_graph_node(db, investigation_id, d_key, "domain", u.domain, u.risk_level, u.reputation_score)
        upsert_graph_edge(db, investigation_id, u_key, d_key, "HOSTED_ON_DOMAIN")

        chain = loads_json(u.redirect_chain_json, [])
        for idx in range(len(chain) - 1):
            src_u = f"url:{chain[idx].get('url', '')}"
            dst_u = f"url:{chain[idx + 1].get('url', '')}"
            if src_u != "url:" and dst_u != "url:" and src_u != dst_u:
                upsert_graph_node(db, investigation_id, src_u, "url", chain[idx]["url"], "low")
                upsert_graph_node(db, investigation_id, dst_u, "url", chain[idx + 1]["url"], "low")
                upsert_graph_edge(db, investigation_id, src_u, dst_u, "REDIRECTS_TO")

    dom_rows = db.query(DomainIntel).filter(DomainIntel.investigation_id == investigation_id).all()
    ip_rows = {r.ip_address: r for r in db.query(IpIntel).filter(IpIntel.investigation_id == investigation_id).all()}

    for d in dom_rows:
        d_key = f"domain:{d.domain}"
        upsert_graph_node(db, investigation_id, d_key, "domain", d.domain, metadata={"registrar": d.registrar, "created": d.whois_created})
        records = loads_json(d.dns_records_json, {})
        for ip_addr in records.get("A", []) + records.get("AAAA", []):
            ip_key = f"ip:{ip_addr}"
            ip_obj = ip_rows.get(ip_addr)
            shared_count = len(loads_json(ip_obj.shared_domains_json, [])) if ip_obj else 1
            ip_sev = "medium" if shared_count > 1 else "informational"
            upsert_graph_node(
                db, investigation_id, ip_key, "ip", ip_addr, severity=ip_sev,
                metadata={"asn": ip_obj.asn if ip_obj else "", "org": ip_obj.asn_org if ip_obj else "", "country": ip_obj.country_code if ip_obj else ""},
            )
            upsert_graph_edge(db, investigation_id, d_key, ip_key, "RESOLVES_TO")
            if ip_obj and ip_obj.asn:
                asn_key = f"asn:{ip_obj.asn}"
                upsert_graph_node(db, investigation_id, asn_key, "asn", f"{ip_obj.asn} ({ip_obj.asn_org})", metadata={"org": ip_obj.asn_org, "country": ip_obj.country_code})
                upsert_graph_edge(db, investigation_id, ip_key, asn_key, "BELONGS_TO_ASN")

        for ns in records.get("NS", [])[:6]:
            ns_key = f"dns_record:NS:{ns}"
            upsert_graph_node(db, investigation_id, ns_key, "dns_record", f"NS {ns}", metadata={"record_type": "NS"})
            upsert_graph_edge(db, investigation_id, d_key, ns_key, "HAS_NAMESERVER")

        for mx in records.get("MX", [])[:5]:
            mx_key = f"dns_record:MX:{mx}"
            upsert_graph_node(db, investigation_id, mx_key, "dns_record", f"MX {mx}", metadata={"record_type": "MX"})
            upsert_graph_edge(db, investigation_id, d_key, mx_key, "HAS_MX_RECORD")

        for sub in loads_json(d.subdomains_json, [])[:25]:
            sub_key = f"subdomain:{sub}"
            upsert_graph_node(db, investigation_id, sub_key, "subdomain", sub)
            upsert_graph_edge(db, investigation_id, sub_key, d_key, "SUBDOMAIN_OF")

        for email in loads_json(d.emails_json, [])[:10]:
            em_key = f"email:{email}"
            upsert_graph_node(db, investigation_id, em_key, "email", email, severity="low")
            upsert_graph_edge(db, investigation_id, d_key, em_key, "REGISTERED_EMAIL")

    cert_rows = db.query(SslCert).filter(SslCert.investigation_id == investigation_id).all()
    for c in cert_rows:
        if not c.sha256_fingerprint:
            continue
        c_key = f"cert:{c.sha256_fingerprint}"
        c_sev = "high" if (c.is_self_signed or c.is_expired) else "informational"
        upsert_graph_node(db, investigation_id, c_key, "ssl_cert", f"TLS {c.sha256_fingerprint[:12]}...", severity=c_sev, metadata={"issuer": c.issuer, "subject": c.subject})
        upsert_graph_edge(db, investigation_id, f"domain:{c.domain}", c_key, "PRESENTS_CERT")
        for san in loads_json(c.san_list_json, [])[:15]:
            clean_san = san.lstrip("*.").lower()
            if clean_san and clean_san != c.domain:
                san_key = f"domain:{clean_san}"
                upsert_graph_node(db, investigation_id, san_key, "domain", clean_san)
                upsert_graph_edge(db, investigation_id, c_key, san_key, "CERT_COVERS_SAN")

    # Files & hashes
    file_rows = db.query(FileSample).filter(FileSample.investigation_id == investigation_id).all()
    for f in file_rows:
        f_key = f"file:{f.sha256}"
        upsert_graph_node(db, investigation_id, f_key, "file", f"{f.filename} ({f.sha256[:10]})", severity=f.severity, risk_score=f.risk_score, metadata={"sha256": f.sha256, "type": f.detected_type})
        for ym in loads_json(f.yara_matches_json, []):
            rule_name = ym.get("rule") if isinstance(ym, dict) else str(ym)
            y_key = f"yara:{rule_name}"
            upsert_graph_node(db, investigation_id, y_key, "yara_rule", rule_name, severity="high", risk_score=70.0)
            upsert_graph_edge(db, investigation_id, f_key, y_key, "MATCHED_YARA")
        ext = loads_json(f.extracted_iocs_json, {})
        for dom in ext.get("domains", [])[:20]:
            dk = f"domain:{dom.lower()}"
            upsert_graph_node(db, investigation_id, dk, "domain", dom.lower(), severity="medium")
            upsert_graph_edge(db, investigation_id, f_key, dk, "CONTAINS_HARDCODED_DOMAIN")
        for ip_addr in ext.get("ips", [])[:20]:
            ik = f"ip:{ip_addr}"
            upsert_graph_node(db, investigation_id, ik, "ip", ip_addr, severity="medium")
            upsert_graph_edge(db, investigation_id, f_key, ik, "CONTAINS_HARDCODED_IP")
        for u in ext.get("urls", [])[:20]:
            uk = f"url:{u}"
            upsert_graph_node(db, investigation_id, uk, "url", u, severity="medium")
            upsert_graph_edge(db, investigation_id, f_key, uk, "CONTAINS_HARDCODED_URL")

    # OSINT mentions
    osint_rows = db.query(OsintFinding).filter(OsintFinding.investigation_id == investigation_id).all()
    for o in osint_rows[:60]:
        if not o.indicator_value:
            continue
        o_key = f"osint:{o.source_name}:{o.dedup_hash[:12]}"
        upsert_graph_node(db, investigation_id, o_key, "osint_source", f"{o.source_name}: {o.title[:40]}", severity="medium" if o.confidence >= 0.75 else "low", metadata={"confidence": o.confidence, "url": o.source_url})
        t_type = o.indicator_type
        if t_type in {"domain", "subdomain"}:
            target_k = f"domain:{o.indicator_value.lower()}"
            upsert_graph_node(db, investigation_id, target_k, "domain", o.indicator_value.lower())
            upsert_graph_edge(db, investigation_id, o_key, target_k, "REPORTS_INDICATOR")
        elif t_type == "ip":
            target_k = f"ip:{o.indicator_value}"
            upsert_graph_node(db, investigation_id, target_k, "ip", o.indicator_value)
            upsert_graph_edge(db, investigation_id, o_key, target_k, "REPORTS_INDICATOR")
        elif t_type == "url":
            target_k = f"url:{o.indicator_value}"
            upsert_graph_node(db, investigation_id, target_k, "url", o.indicator_value)
            upsert_graph_edge(db, investigation_id, o_key, target_k, "REPORTS_INDICATOR")


def get_graph_payload(
    db: Session,
    investigation_id: int,
    node_types: list[str] | None = None,
    min_severity: str | None = None,
    search_query: str | None = None,
) -> dict[str, Any]:
    from app.utils.helpers import SEVERITY_ORDER

    ingest_infrastructure_into_graph(db, investigation_id)
    db.commit()

    nodes = db.query(GraphNode).filter(GraphNode.investigation_id == investigation_id).all()
    edges = db.query(GraphEdge).filter(GraphEdge.investigation_id == investigation_id).all()

    min_rank = SEVERITY_ORDER.get((min_severity or "informational").lower(), 1)
    q = (search_query or "").strip().lower()

    filtered_nodes = []
    allowed_keys: set[str] = set()
    for n in nodes:
        if node_types and n.node_type not in node_types:
            continue
        if SEVERITY_ORDER.get(n.severity, 1) < min_rank:
            continue
        if q and q not in n.label.lower() and q not in n.node_key.lower() and q not in n.node_type.lower():
            continue
        allowed_keys.add(n.node_key)
        filtered_nodes.append({
            "id": n.node_key,
            "node_type": n.node_type,
            "label": n.label,
            "severity": n.severity,
            "risk_score": n.risk_score,
            "metadata": loads_json(n.metadata_json, {}),
        })

    filtered_edges = []
    for e in edges:
        if e.source_key in allowed_keys and e.target_key in allowed_keys:
            filtered_edges.append({
                "id": f"{e.source_key}->{e.relationship_type}->{e.target_key}",
                "source": e.source_key,
                "target": e.target_key,
                "relationship": e.relationship_type,
                "weight": e.weight,
                "metadata": loads_json(e.metadata_json, {}),
            })

    return {
        "investigation_id": investigation_id,
        "node_count": len(filtered_nodes),
        "edge_count": len(filtered_edges),
        "nodes": filtered_nodes,
        "edges": filtered_edges,
    }


def expand_graph_node(db: Session, investigation_id: int, node_key: str) -> dict[str, Any]:
    """Expand a selected node by pivoting to live DNS/IP/cert or cross-investigation matches."""
    from app.engines.url_infra import inspect_ip_intel, inspect_tls_certificate, resolve_dns_records

    node = (
        db.query(GraphNode)
        .filter(GraphNode.investigation_id == investigation_id, GraphNode.node_key == node_key)
        .first()
    )
    if not node:
        return {"expanded": False, "reason": "Node not found", "added_nodes": 0}

    added = 0
    if node.node_type in {"domain", "subdomain"}:
        domain = node.label
        dns_res = resolve_dns_records(domain)
        for ip_addr in dns_res["records"].get("A", []) + dns_res["records"].get("AAAA", []):
            ik = f"ip:{ip_addr}"
            ip_info = inspect_ip_intel(ip_addr)
            upsert_graph_node(db, investigation_id, ik, "ip", ip_addr, metadata={"asn": ip_info["asn"], "org": ip_info["asn_org"]})
            upsert_graph_edge(db, investigation_id, node_key, ik, "RESOLVES_TO")
            added += 1
        tls = inspect_tls_certificate(domain)
        if tls.get("sha256_fingerprint"):
            ck = f"cert:{tls['sha256_fingerprint']}"
            upsert_graph_node(db, investigation_id, ck, "ssl_cert", f"TLS {tls['sha256_fingerprint'][:12]}...", metadata={"issuer": tls["issuer"]})
            upsert_graph_edge(db, investigation_id, node_key, ck, "PRESENTS_CERT")
            added += 1

    elif node.node_type == "ip":
        ip_addr = node.label
        matching_iocs = db.query(IOC).filter(IOC.normalized_value == ip_addr, IOC.investigation_id != investigation_id).all()
        for m in matching_iocs[:15]:
            piv_key = f"investigation:{m.investigation_id}"
            upsert_graph_node(db, investigation_id, piv_key, "investigation", f"Case #{m.investigation_id}", severity=m.severity)
            upsert_graph_edge(db, investigation_id, node_key, piv_key, "SHARED_ACROSS_CASE")
            added += 1

    elif node.node_type == "url":
        host = (urlparse(node.label).hostname or "").lower()
        if host:
            dk = f"domain:{host}"
            upsert_graph_node(db, investigation_id, dk, "domain", host)
            upsert_graph_edge(db, investigation_id, node_key, dk, "HOSTED_ON_DOMAIN")
            added += 1

    record_audit(db, "graph_node_expanded", {"node_key": node_key, "added_relationships": added}, investigation_id)
    db.commit()
    payload = get_graph_payload(db, investigation_id)
    payload["expanded"] = True
    payload["expanded_node"] = node_key
    payload["added_relationships"] = added
    return payload


def export_graphml(db: Session, investigation_id: int) -> str:
    """Serialize investigation graph to standard GraphML XML."""
    payload = get_graph_payload(db, investigation_id)
    graphml = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    key_type = ET.SubElement(graphml, "key", id="d0", **{"for": "node", "attr.name": "node_type", "attr.type": "string"})
    key_sev = ET.SubElement(graphml, "key", id="d1", **{"for": "node", "attr.name": "severity", "attr.type": "string"})
    key_rel = ET.SubElement(graphml, "key", id="d2", **{"for": "edge", "attr.name": "relationship", "attr.type": "string"})
    _ = (key_type, key_sev, key_rel)

    graph_el = ET.SubElement(graphml, "graph", id=f"investigation_{investigation_id}", edgedefault="directed")
    for n in payload["nodes"]:
        nel = ET.SubElement(graph_el, "node", id=n["id"])
        d_type = ET.SubElement(nel, "data", key="d0")
        d_type.text = n["node_type"]
        d_sev = ET.SubElement(nel, "data", key="d1")
        d_sev.text = n["severity"]

    for idx, e in enumerate(payload["edges"]):
        eel = ET.SubElement(graph_el, "edge", id=f"e{idx}", source=e["source"], target=e["target"])
        d_rel = ET.SubElement(eel, "data", key="d2")
        d_rel.text = e["relationship"]

    return ET.tostring(graphml, encoding="unicode")
