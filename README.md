# SentinelRE — Malware Audit & Reverse Engineering Intelligence Platform

**SentinelRE** is a locally hosted, full-stack **Malware Audit, Threat Infrastructure Correlation, Static Reverse Engineering, OSINT, Dataset Labeling, and Hyper-V Sandbox Orchestration** web platform designed for Windows SOC analysts and malware researchers.

> **Zero Paid APIs • Zero VirusTotal Dependency • Strict Non-Execution on Host**

---

## Core Capabilities

1. **Interconnected URL & Infrastructure Engine**: Bulk URL triage, DNS (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`), subdomain discovery (`crt.sh` + DNS probes), RDAP/WHOIS, Team Cymru BGP/ASN intelligence, X.509 SSL/TLS inspection, HTTP redirect-chain tracing, and shared-infrastructure correlation.
2. **VTGraph-Inspired Relationship Explorer**: Interactive Cytoscape.js graph linking URLs, domains, subdomains, IPs, ASNs, DNS records, certificates, emails, files, YARA hits, and OSINT findings with live node expansion, filtering, search/pivot, and JSON/GraphML/PNG export.
3. **Deep Source Code & Binary/Document Inspection**: Zip-Slip/Zip-Bomb-safe archive extraction, multi-language AST & pattern auditing (Python, JS/TS, PHP, PowerShell, Bash, C/C++), PE analysis (`pefile` + `LIEF`), PDF/OOXML inspection (`PyMuPDF`), SHA-256/SHA-1/MD5 hashing, entropy calculation, and dual-engine YARA (`yara-x` + `yara-python`).
4. **Multi-Source OSINT Intelligence**: Search dork synthesis, Certificate Transparency (`crt.sh`), public DNS/RDAP, public GitHub Search API, and open community feeds (`URLhaus`, `Feodo Tracker`, `OpenPhish`) with deduplication, provenance tagging, and confidence scoring.
5. **1,000,000-Record Malware Dataset & Automated Labeling**: Streaming chunked `CSV`/`JSON`/`JSONL` ingestion, SHA-256 deduplication, indicator normalization, heuristic auto-labeling strictly separated from analyst-verified ground truth, and an immutable label audit trail.
6. **Hyper-V Malware Analysis Laboratory**: Windows Hyper-V probing, isolated `Private` virtual switch provisioning, `AnalysisVM` & checkpointed `SandboxVM` job manifests, snapshot rollback scripts, and behavioral telemetry ingestion.
7. **13-Section Professional PDF Reports**: ReportLab executive/technical PDFs with charts, topology previews, IOC tables, evidence provenance, and CSV/JSON exports.

---

## Quick Start (Windows)

```powershell
# 1. Start both Backend (127.0.0.1:8000) and Frontend (127.0.0.1:5173)
.\start-dev.ps1

# Or serve the prebuilt production frontend directly from FastAPI on http://127.0.0.1:8000
$env:PYTHONPATH = "backend"
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

---

## Documentation Index

- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema & 1M Scale Design](docs/DATABASE_SCHEMA.md)
- [Installation Guide](docs/INSTALLATION_GUIDE.md)
- [Analyst User Guide](docs/USER_GUIDE.md)
- [Security Architecture](docs/SECURITY_ARCHITECTURE.md)
- [Hyper-V Lab Configuration Guide](docs/HYPERV_LAB_GUIDE.md)
- [Testing Documentation](docs/TESTING_DOCUMENTATION.md)
- [7-Day Development Checklist](docs/DEVELOPMENT_CHECKLIST.md)
- [Final Presentation & Demo Script](docs/FINAL_PRESENTATION.md)
