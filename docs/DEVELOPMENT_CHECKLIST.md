# SentinelRE — 7-Day Development Checklist

- [x] **Day 1 — Architecture & Foundation**
  - [x] Define modular system architecture (`ARCHITECTURE.md`)
  - [x] Design relational, graph, and 1M-record dataset database schema (`DATABASE_SCHEMA.md`)
  - [x] Initialize Python 3.12 virtual environment and verify wheels (`yara-x`, `yara-python`, `lief`, `pefile`, `pymupdf`, `reportlab`, `fastapi`, `sqlalchemy`, `dnspython`, `cryptography`)
  - [x] Initialize FastAPI core (`config.py`, `database.py`, SQLAlchemy models, Pydantic schemas, `main.py`)
  - [x] Initialize React + TypeScript + Tailwind + Cytoscape.js + Recharts frontend shell with all 13 navigation routes

- [x] **Day 2 — URL & Infrastructure Intelligence**
  - [x] Bulk URL ingestion & normalization engine
  - [x] Live DNS record enumeration (A, AAAA, MX, NS, TXT, CNAME, SOA) + subdomain heuristics
  - [x] RDAP/WHOIS & IP/ASN intelligence (Team Cymru + RDAP)
  - [x] SSL/TLS X.509 certificate inspection & HTTP redirect-chain tracer
  - [x] Cross-target suspicious infrastructure correlation

- [x] **Day 3 — VTGraph & OSINT Engine**
  - [x] Graph relationship engine (nodes, edges, expand/pivot, filter, JSON/GraphML export)
  - [x] Interactive Cytoscape.js VTGraph Explorer UI
  - [x] OSINT intelligence module (Google Dork builder, `crt.sh`, public GitHub API, URLhaus/Feodo/OpenPhish public feeds, deduplication, provenance, confidence scoring)

- [x] **Day 4 — Source Code & Static Malware Analysis**
  - [x] Safe quarantine upload handler + Zip-Slip / Zip-Bomb validator + safe repository URL fetcher
  - [x] Static analyzer (`SHA-256`/`SHA-1`/`MD5`, entropy, strings, `pefile` + `LIEF`, `PyMuPDF`, `yara-x` / `yara-python`)
  - [x] Multi-language source code auditor (Python, JS, PHP, PowerShell, Bash, C/C++) with 5-tier severity findings

- [x] **Day 5 — Malware Dataset & Automated Labeling (1M Scale)**
  - [x] Streaming chunked CSV/JSON/JSONL ingestion pipeline
  - [x] SHA-256 deduplication, indicator normalization, batch metrics
  - [x] Rule-based automated labeling separated from analyst-verified ground truth
  - [x] Audit trail (`label_history`), search/filtering, batch auto-labeling, dataset export

- [x] **Day 6 — Hyper-V Lab & PDF Reporting**
  - [x] Windows Hyper-V detection + PowerShell scripts (`01`-`04`) for isolated virtual switch, Analysis VM, Sandbox VM, snapshot rollback
  - [x] Sandbox job queue & telemetry artifact ingestion API
  - [x] 13-section ReportLab PDF report generator + CSV & JSON exports

- [x] **Day 7 — Integration, Testing & Final Presentation**
  - [x] Comprehensive pytest suite for all backend engines and FastAPI routers
  - [x] End-to-end live server + frontend production build verification
  - [x] Safe harmless demo artifacts, demo dataset (1,000 records), and full documentation suite
  - [x] 16-section Final Presentation slides (`FINAL_PRESENTATION.md`)
