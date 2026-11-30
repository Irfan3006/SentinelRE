# SentinelRE — System Architecture & Engineering Blueprint

## 1. Executive Architectural Overview

**SentinelRE** is a locally hosted, modular **Malware Audit & Reverse Engineering Intelligence Platform** engineered for SOC analysts, malware reverse engineers, and threat intelligence researchers on Windows workstations.

The architecture strictly separates:
1. **Presentation Layer (`frontend/`)**: React 19 + TypeScript + Vite + Tailwind CSS v4 + Cytoscape.js + Recharts dark-mode SOC console with 13 unified workspace views.
2. **API & Orchestration Layer (`backend/app/routers/`)**: FastAPI asynchronous REST endpoints validated via Pydantic v2 DTOs, enforcing strict upload validation, SSRF protection, CORS localization (`localhost`/`127.0.0.1`), and audit logging.
3. **Modular Analysis Engines (`backend/app/engines/`)**:
   - **URL & Infrastructure Engine (`url_infra.py`)**: Bulk URL parsing, DNS record enumeration (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`), RDAP/WHOIS resolution, ASN/BGP mapping, TLS/SSL X.509 certificate inspection, step-by-step HTTP redirect-chain tracing, and cross-target infrastructure correlation.
   - **VTGraph-Inspired Relationship Engine (`graph_engine.py`)**: Entity-relationship graph builder (`GraphNode`, `GraphEdge`) linking domains, subdomains, IPs, ASNs, DNS records, certificates, URLs, files, hashes, YARA matches, emails, and IOCs—without any VirusTotal API dependency.
   - **Static File & Binary Inspection Engine (`static_analyzer.py`)**: Cryptographic hashing (`SHA-256`, `SHA-1`, `MD5`), magic byte detection, Shannon entropy calculation, ASCII/UTF-16 string extraction, PE header/import/section/imphash parsing (`pefile` + `LIEF`), PDF/document analysis (`PyMuPDF`), and dual-engine YARA (`yara-x` primary + `yara-python` fallback).
   - **Deep Source Code Auditor (`source_auditor.py`)**: Zip-Slip/Zip-Bomb-safe recursive archive inspection, AST/token/pattern auditing for Python, JavaScript/TypeScript, PHP, PowerShell, Bash, and C/C++, obfuscation/encoded payload detection, hardcoded IP/domain/URL extraction, persistence indicators, and dangerous API classification.
   - **OSINT Intelligence Engine (`osint_engine.py`)**: Google/Search Dork query synthesis, Certificate Transparency (`crt.sh`) querying, public RDAP/DNS correlation, public GitHub code/repo lookup, authorized unauthenticated threat feeds (`URLhaus`, `Feodo Tracker`, `OpenPhish`), deduplication, provenance, and confidence scoring.
   - **Scalable Malware Dataset & Automated Labeling Engine (`dataset_pipeline.py`)**: Streaming chunked ingestion (`CSV`, `JSON`, `JSONL`) engineered to scale cleanly to **1,000,000+ records** using batched SQL inserts, SHA-256 deduplication, indicator normalization, rule-based automated labeling (strictly separated from analyst-verified ground truth), and immutable label history auditing.
   - **Hyper-V Lab Orchestrator (`hyperv_lab.py`)**: Windows Hyper-V capability detector (`Get-VM`, `Get-VMSwitch`), isolated virtual switch verification, sandbox job manifest & quarantine artifact exchange, and snapshot rollback orchestration—guaranteeing **zero malware execution on the host**.
   - **Professional Reporting Engine (`report_generator.py`)**: 13-section ReportLab PDF dossier generator with embedded charts, severity matrices, IOC tables, relationship topology summaries, provenance references, plus JSON and CSV exports.
4. **Persistence & Quarantine Layer (`backend/data/`)**:
   - SQLite with WAL mode (`journal_mode=WAL`, `synchronous=NORMAL`, tuned cache/indexes) for zero-config localhost deployment, switchable via `DATABASE_URL` to PostgreSQL for multi-million-row scale.
   - Non-executable hashed quarantine store (`backend/data/quarantine/<sha256>.bin`) with strict host isolation.
5. **Isolated Dynamic Analysis Lab (`hyperv/`)**:
   - Dedicated Hyper-V `Internal`/`Private` Virtual Switch (`SentinelRE-Isolated`), static **Analysis VM** (Ghidra, x64dbg, Detect It Easy, PE-bear, FLOSS), and checkpointed **Sandbox VM** (Sysmon, Wireshark, FakeNet-NG, Volatility 3).

---

## 2. High-Level Data Flow

```
                     ┌─────────────────────────────────────────┐
                     │       React + Cytoscape.js Frontend     │
                     │  (13 Modules | Dark SOC UI | Localhost) │
                     └────────────────────┬────────────────────┘
                                          │ REST / JSON / Multipart (127.0.0.1)
                     ┌────────────────────▼────────────────────┐
                     │        FastAPI Application Gateway       │
                     │  Validation | SSRF Guard | Audit Logger  │
                     └──┬───────┬───────┬───────┬──────┬───┬───┘
                        │       │       │       │      │   │
        ┌───────────────▼─┐  ┌──▼────┐ ┌▼─────┐ │  ┌───▼───▼────────┐
        │ URL/Infra/OSINT │  │Static │ │VTGraph│ │  │Dataset (1M) &  │
        │ DNS/RDAP/TLS/CT │  │YARA-X │ │Engine │ │  │Auto-Labeling   │
        └───────────────┬─┘  │LIEF/PE│ └───┬───┘ │  └───────┬────────┘
                        │    └───┬───┘     │     │          │
                        └────────┼─────────┘     │          │
                                 ▼               ▼          ▼
                     ┌──────────────────────────────────────────┐
                     │   SQLite (WAL) / PostgreSQL + Quarantine │
                     └────────────────────┬─────────────────────┘
                                          │ Controlled Job Manifest / Artifacts
                     ┌────────────────────▼─────────────────────┐
                     │      Hyper-V Isolated Malware Lab        │
                     │  Analysis VM (Static) | Sandbox VM (Dyn) │
                     │  Isolated vSwitch (No Host/Net Bridging) │
                     └──────────────────────────────────────────┘
```

---

## 3. MVP vs. Advanced Capabilities Matrix

| Module | MVP (Core Delivered Now) | Advanced / Scale Extensions |
|---|---|---|
| **Localhost Platform** | FastAPI + React/Vite dark SOC console, SQLite WAL, 13 working modules | PostgreSQL + Redis/Celery distributed worker queue |
| **URL & Infrastructure** | Bulk URL analysis, all 7 DNS record types, RDAP/WHOIS, Cymru ASN, TLS X.509, redirect chain, shared-infra correlation | Passive DNS / BGP looking-glass historical feeds |
| **VTGraph Explorer** | Interactive Cytoscape.js graph, 10+ node/edge classes, expand node, search/pivot, filter, JSON/GraphML export | Neo4j / Memgraph backend for billion-edge subgraphs |
| **Source & File Scanner** | ZIP/dir/repo-URL/PE/doc static engine, YARA-X + YARA, `pefile`/`LIEF`, `PyMuPDF`, 5-tier severity findings | Decompilation bridge via headless Ghidra script in Analysis VM |
| **OSINT Intelligence** | Search Dork generator, `crt.sh`, public GitHub API, URLhaus/Feodo/OpenPhish public feeds, dedup, confidence & provenance | Authenticated private MISP / OpenCTI connector synchronization |
| **Dataset & Labeling** | Chunked CSV/JSON/JSONL ingestion (1M-ready schema), SHA-256 dedup, rule auto-labeling, analyst verification & audit log | Embedding/ML classifier trained on verified dataset labels |
| **Hyper-V Lab** | Host Hyper-V probing, isolated vSwitch & VM provisioning PS1 scripts, job queue, snapshot rollback & artifact ingestion | Automated WinRM/VMBus zero-network VM copy & Procmon/Sysmon parser |
| **Reporting** | 13-section ReportLab PDF with charts/tables + CSV & JSON exports | Custom TLP classification branding & STIX 2.1 bundle export |

---

## 4. Explicit Data Provenance Policy

Every record, IOC, OSINT observation, and lab execution status records a `data_status` / `provenance` marker distinguishing:
- **`real_observed`**: Directly computed locally (hashes, YARA, PE, AST) or returned by a live DNS/RDAP/TLS/HTTP/CT/feed query.
- **`generated_query`**: Analyst search queries (e.g., Google Dorks) deterministically synthesized from target indicators.
- **`unavailable`**: Upstream network/DNS/API unreachable, rate-limited, or Hyper-V not provisioned on host (exact reason logged; never fabricated).
- **`blueprint_template`**: Controlled VM setup commands or dry-run sandbox job manifests awaiting live Hyper-V execution.
