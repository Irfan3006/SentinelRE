from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.config import EXPORTS_DIR, REPORTS_DIR
from app.models.investigation import Investigation
from app.utils.helpers import SEVERITY_ORDER, loads_json


SEVERITY_HEX = {
    "critical": colors.HexColor("#EF4444"),
    "high": colors.HexColor("#F97316"),
    "medium": colors.HexColor("#EAB308"),
    "low": colors.HexColor("#38BDF8"),
    "informational": colors.HexColor("#94A3B8"),
}


def _safe_p(text: Any, style: ParagraphStyle) -> Paragraph:
    cleaned = str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return Paragraph(cleaned, style)


def _severity_bar_chart(counts: dict[str, int]) -> Drawing:
    drawing = Drawing(460, 170)
    chart = VerticalBarChart()
    chart.x = 45
    chart.y = 30
    chart.height = 115
    chart.width = 390
    order = ["critical", "high", "medium", "low", "informational"]
    chart.data = [[counts.get(k, 0) for k in order]]
    chart.categoryAxis.categoryNames = [k.upper() for k in order]
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueStep = max(1, max(counts.values() or [1]) // 4)
    chart.bars[0].fillColor = colors.HexColor("#0EA5E9")
    drawing.add(chart)
    return drawing


def _graph_topology_drawing(nodes: list[Any], edges: list[Any]) -> Drawing:
    """Render a compact ReportLab vector topology preview of the VTGraph entities."""
    drawing = Drawing(480, 170)
    drawing.add(Rect(0, 0, 480, 170, fillColor=colors.HexColor("#0F172A"), strokeColor=colors.HexColor("#334155")))
    if not nodes:
        drawing.add(String(150, 85, "No relationship graph nodes captured yet.", fillColor=colors.white, fontSize=10))
        return drawing

    sample_nodes = nodes[:12]
    positions: dict[str, tuple[float, float]] = {}
    cols = 4
    for idx, n in enumerate(sample_nodes):
        col = idx % cols
        row = idx // cols
        x = 55 + col * 115
        y = 135 - row * 48
        positions[n.node_key] = (x, y)

    for e in edges:
        if e.source_key in positions and e.target_key in positions:
            x1, y1 = positions[e.source_key]
            x2, y2 = positions[e.target_key]
            drawing.add(Line(x1, y1, x2, y2, strokeColor=colors.HexColor("#475569"), strokeWidth=1))

    for n in sample_nodes:
        x, y = positions[n.node_key]
        col = SEVERITY_HEX.get(n.severity, colors.HexColor("#38BDF8"))
        drawing.add(Rect(x - 42, y - 12, 84, 24, rx=4, ry=4, fillColor=colors.HexColor("#1E293B"), strokeColor=col, strokeWidth=1.2))
        lbl = (n.label[:13] + "..") if len(n.label) > 15 else n.label
        drawing.add(String(x - 37, y - 3, lbl, fillColor=colors.white, fontSize=7))
    return drawing


def generate_pdf_report(db: Session, investigation: Investigation) -> Path:
    """Generate a complete 13-section professional cybersecurity investigation PDF via ReportLab."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    pdf_path = REPORTS_DIR / f"{investigation.case_code}_{ts}.pdf"

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], textColor=colors.HexColor("#0F172A"), fontSize=14, spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=13, textColor=colors.HexColor("#1E293B"))
    small = ParagraphStyle("Small", parent=styles["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#334155"))

    doc = SimpleDocTemplate(str(pdf_path), pagesize=LETTER, leftMargin=0.65 * inch, rightMargin=0.65 * inch, topMargin=0.65 * inch, bottomMargin=0.65 * inch)
    story: list[Any] = []

    findings = sorted(investigation.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 1), reverse=True)
    sev_counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    for sf in investigation.source_findings:
        sev_counts[sf.severity] = sev_counts.get(sf.severity, 0) + 1

    # Title Banner
    story.append(Paragraph(f"<b>SENTINELRE THREAT AUDIT &amp; MALWARE INVESTIGATION REPORT</b>", ParagraphStyle("Title", parent=styles["Title"], fontSize=17, textColor=colors.HexColor("#0284C7"))))
    story.append(Paragraph(f"Case Code: <b>{investigation.case_code}</b> | Severity: <b>{investigation.severity.upper()}</b> | Risk Score: <b>{investigation.risk_score}/100</b>", body))
    story.append(Paragraph(f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}", small))
    story.append(Spacer(1, 12))

    # 1. Executive Summary
    story.append(Paragraph("1. Executive Summary", h1))
    story.append(_safe_p(
        f"This report documents the forensic, infrastructure, static binary/source, and OSINT findings for case {investigation.case_code} ('{investigation.title}'). "
        f"SentinelRE recorded {len(findings)} high-level findings, {len(investigation.source_findings)} source-code audit detections, "
        f"{len(investigation.url_analyses)} URL inspections, {len(investigation.file_samples)} quarantined file samples, and {len(investigation.iocs)} normalized IOCs. "
        f"Overall risk score is assessed at {investigation.risk_score}/100 ({investigation.severity.upper()}).",
        body,
    ))

    # 2. Investigation Overview
    story.append(Paragraph("2. Investigation Overview", h1))
    overview_table = Table([
        ["Case Code", investigation.case_code, "Status", investigation.status.upper()],
        ["Created (UTC)", investigation.created_at.isoformat(), "Updated (UTC)", investigation.updated_at.isoformat()],
        ["URLs Analyzed", str(len(investigation.url_analyses)), "Files Quarantined", str(len(investigation.file_samples))],
        ["Unique IOCs", str(len(investigation.iocs)), "OSINT Items", str(len(investigation.osint_findings))],
    ], colWidths=[1.3 * inch, 2.2 * inch, 1.3 * inch, 2.2 * inch])
    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#E2E8F0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
    ]))
    story.append(overview_table)
    if investigation.analyst_notes:
        story.append(Spacer(1, 6))
        story.append(_safe_p(f"Analyst Notes: {investigation.analyst_notes}", body))

    # 3. Target Information
    story.append(Paragraph("3. Target Information", h1))
    targets_rows = [["Type", "Target Identifier", "Risk / Type", "Status"]]
    for u in investigation.url_analyses[:15]:
        targets_rows.append(["URL", u.normalized_url[:65], f"{u.risk_level.upper()} ({u.reputation_score})", u.data_status])
    for fs in investigation.file_samples[:15]:
        targets_rows.append(["File", f"{fs.filename} ({fs.sha256[:16]}...)", f"{fs.severity.upper()} ({fs.detected_type})", "real_observed"])
    if len(targets_rows) == 1:
        targets_rows.append(["N/A", "No URL or file targets ingested", "-", "-"])
    t_tbl = Table(targets_rows, colWidths=[0.8 * inch, 3.1 * inch, 1.8 * inch, 1.3 * inch])
    t_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story.append(t_tbl)

    # 4. Technical Findings
    story.append(Paragraph("4. Technical Findings", h1))
    f_rows = [["Severity", "Module", "Title", "Provenance"]]
    for f in findings[:25]:
        f_rows.append([f.severity.upper(), f.module, f.title[:58], f.data_status])
    if len(f_rows) == 1:
        f_rows.append(["INFO", "-", "No critical/high findings recorded", "real_observed"])
    f_tbl = Table(f_rows, colWidths=[1.0 * inch, 1.2 * inch, 3.6 * inch, 1.2 * inch])
    f_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story.append(f_tbl)

    # 5. DNS and Infrastructure Analysis
    story.append(Paragraph("5. DNS and Infrastructure Analysis", h1))
    if investigation.domain_intels:
        d_rows = [["Domain", "Registrar", "A / NS Summary", "Subdomains"]]
        for d in investigation.domain_intels[:12]:
            recs = loads_json(d.dns_records_json, {})
            subs = loads_json(d.subdomains_json, [])
            summary = f"A:{','.join(recs.get('A', [])[:2])} NS:{','.join(recs.get('NS', [])[:2])}"
            d_rows.append([d.domain[:26], (d.registrar or "N/A")[:24], summary[:36], str(len(subs))])
        d_tbl = Table(d_rows, colWidths=[1.7 * inch, 1.6 * inch, 2.7 * inch, 1.0 * inch])
        d_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
        story.append(d_tbl)
    else:
        story.append(Paragraph("No domain DNS/RDAP records recorded for this investigation.", body))

    # 6. Source Code Analysis
    story.append(Paragraph("6. Source Code Analysis", h1))
    if investigation.source_findings:
        sf_rows = [["Severity", "Language", "Rule", "File : Line"]]
        for sf in investigation.source_findings[:25]:
            sf_rows.append([sf.severity.upper(), sf.language, sf.rule_id, f"{Path(sf.file_path).name}:{sf.line_number}"])
        sf_tbl = Table(sf_rows, colWidths=[1.0 * inch, 1.0 * inch, 2.3 * inch, 2.7 * inch])
        sf_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
        story.append(sf_tbl)
    else:
        story.append(Paragraph("No source code audit findings recorded.", body))

    # 7. Malware Indicators
    story.append(Paragraph("7. Malware Indicators", h1))
    if investigation.file_samples:
        for fs in investigation.file_samples[:10]:
            ym = loads_json(fs.yara_matches_json, [])
            y_names = ", ".join(m.get("rule", "") for m in ym) or "None"
            story.append(_safe_p(f"• {fs.filename} | SHA-256: {fs.sha256} | Entropy: {fs.entropy} | YARA: {y_names}", body))
    else:
        story.append(Paragraph("No binary or file samples analyzed.", body))

    # 8. IOC List
    story.append(Paragraph("8. IOC List", h1))
    ioc_rows = [["Type", "Value", "Severity", "Source Module"]]
    for ioc in investigation.iocs[:40]:
        ioc_rows.append([ioc.ioc_type, ioc.value[:52], ioc.severity.upper(), ioc.source_module])
    if len(ioc_rows) == 1:
        ioc_rows.append(["-", "No IOCs extracted", "-", "-"])
    ioc_tbl = Table(ioc_rows, colWidths=[1.0 * inch, 3.6 * inch, 1.0 * inch, 1.4 * inch])
    ioc_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story.append(ioc_tbl)

    story.append(PageBreak())

    # 9. Relationship Graph
    story.append(Paragraph("9. Relationship Graph", h1))
    story.append(Paragraph(f"VTGraph topology captures {len(investigation.graph_nodes)} entities and {len(investigation.graph_edges)} relationships (top nodes previewed below):", body))
    story.append(Spacer(1, 6))
    story.append(_graph_topology_drawing(investigation.graph_nodes, investigation.graph_edges))

    # 10. Risk Assessment
    story.append(Paragraph("10. Risk Assessment", h1))
    story.append(Paragraph("Severity Distribution Across Technical & Source Findings:", body))
    story.append(_severity_bar_chart(sev_counts))

    # 11. Evidence and References
    story.append(Paragraph("11. Evidence and References", h1))
    for o in investigation.osint_findings[:15]:
        story.append(_safe_p(f"• [{o.data_status}] {o.source_name}: {o.title} (Confidence: {o.confidence}) — {o.source_url or o.dork_query}", small))
    if not investigation.osint_findings:
        story.append(Paragraph("All evidence provenance hashes and timestamps are preserved in the local investigation audit log.", body))

    # 12. Mitigation Recommendations
    story.append(Paragraph("12. Mitigation Recommendations", h1))
    mitigations = [
        "Quarantine and block confirmed malicious SHA-256 hashes, C2 IP addresses, and domains across EDR/proxy/firewall controls.",
        "Execute any suspect binary or macro-enabled document strictly inside the isolated Hyper-V Sandbox VM (SentinelRE-Isolated switch) prior to detonation analysis.",
        "Eliminate dynamic code execution primitives (eval/exec/IEX) and verify third-party script integrity via cryptographic checksums.",
        "Monitor Windows Event / Sysmon logs for persistence mechanisms (Registry Run keys, scheduled tasks, unexpected child shells).",
    ]
    for m in mitigations:
        story.append(_safe_p(f"• {m}", body))

    # 13. Conclusion
    story.append(Paragraph("13. Conclusion", h1))
    story.append(_safe_p(
        f"Investigation {investigation.case_code} completed static, infrastructure, graph correlation, and OSINT triage under strict non-execution host safeguards. "
        f"Analysts should review verified indicators and export the accompanying CSV/JSON datasets for SIEM ingestion.",
        body,
    ))

    doc.build(story)
    return pdf_path


def export_investigation_json(investigation: Investigation) -> Path:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = EXPORTS_DIR / f"{investigation.case_code}_findings.json"
    payload = {
        "case_code": investigation.case_code,
        "title": investigation.title,
        "severity": investigation.severity,
        "risk_score": investigation.risk_score,
        "generated_at": datetime.now(timezone.utc).isoformat(),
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
                "data_status": f.data_status,
            }
            for f in investigation.findings
        ],
        "iocs": [
            {
                "type": i.ioc_type,
                "value": i.value,
                "severity": i.severity,
                "confidence": i.confidence,
                "source_module": i.source_module,
            }
            for i in investigation.iocs
        ],
        "source_findings": [
            {
                "file_path": s.file_path,
                "language": s.language,
                "line_number": s.line_number,
                "rule_id": s.rule_id,
                "severity": s.severity,
                "description": s.description,
            }
            for s in investigation.source_findings
        ],
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def export_investigation_csv(investigation: Investigation) -> Path:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = EXPORTS_DIR / f"{investigation.case_code}_findings.csv"
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["record_kind", "module_or_type", "severity", "title_or_value", "evidence_or_source", "data_status"])
    for f in investigation.findings:
        writer.writerow(["finding", f.module, f.severity, f.title, f.evidence_ref, f.data_status])
    for i in investigation.iocs:
        writer.writerow(["ioc", i.ioc_type, i.severity, i.value, i.source_module, "real_observed"])
    for s in investigation.source_findings:
        writer.writerow(["source_finding", s.language, s.severity, f"{s.rule_id}: {s.description}", f"{s.file_path}:{s.line_number}", "real_observed"])
    out_path.write_text(buf.getvalue(), encoding="utf-8")
    return out_path
