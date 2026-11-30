# SentinelRE — Final Project Presentation ("Road to Final")

---

## Slide 1 — Project Background
- Modern cyber incidents combine multi-stage delivery URLs, shared C2 hosting infrastructure, obfuscated scripts/binaries, and high-volume IOC feeds.
- Malware analysts routinely juggle fragmented tools (browser scanners, CLI DNS/WHOIS tools, standalone YARA, spreadsheets, and manual Word reports).
- **SentinelRE** unifies these capabilities in a single, locally hosted, privacy-preserving intelligence workbench without relying on paid APIs or uploading sensitive samples to third-party clouds.

---

## Slide 2 — Problem Statement
1. **Single-URL scanners miss campaign context**: Evaluating one URL in isolation hides shared IPs, ASNs, and reused TLS certificates.
2. **External API dependencies create cost & OPSEC risks**: Uploading proprietary source code or suspect artifacts to public scanners leaks investigation targets.
3. **Dataset scaling & label drift**: High-volume malware corpora require fast deduplication and strict separation between automated heuristics and analyst ground truth.
4. **Host safety vs. dynamic analysis**: Executing untrusted payloads directly on analyst workstations risks host compromise.

---

## Slide 3 — Project Objectives
- Deliver a **localhost web platform** (`FastAPI` + `React/TypeScript`) optimized for Windows workstations.
- Build an **interconnected URL & infrastructure correlation engine** (DNS, RDAP, ASN, TLS, HTTP redirects).
- Implement a **VTGraph-inspired interactive relationship explorer** (Cytoscape.js, zero VirusTotal dependency).
- Provide **non-executing static file & multi-language source auditing** (`YARA-X`, `pefile`, `LIEF`, `PyMuPDF`, AST).
- Build a **scalable 1,000,000-record dataset & automated labeling pipeline** with human verification.
- Integrate a **Hyper-V isolated malware analysis lab** and **13-section ReportLab PDF reporting**.

---

## Slide 4 — System Architecture
- **Frontend (`frontend/`)**: Dark-mode SOC dashboard (13 routes), Cytoscape.js relationship canvas, Recharts visualizations.
- **API Gateway (`backend/app/routers/`)**: FastAPI REST endpoints with Pydantic v2 validation, localhost CORS, SSRF guard, and Zip-Slip protection.
- **Analysis Engines (`backend/app/engines/`)**: Modular engines for Infrastructure, VTGraph, Static Binaries, Source Auditing, OSINT, Dataset Pipeline, Hyper-V Lab, and PDF Reporting.
- **Persistence (`backend/data/`)**: SQLite WAL (PostgreSQL-ready via `SENTINEL_DATABASE_URL`) + hashed non-executable `.quarantine` store.
- **Isolated Lab (`hyperv/`)**: Private vSwitch + AnalysisVM + checkpointed SandboxVM.

---

## Slide 5 — Technology Stack
- **Frontend**: React 18, TypeScript, Tailwind CSS v4, Cytoscape.js, Recharts, Lucide Icons, Vite.
- **Backend**: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0, Uvicorn.
- **Static & Threat Engines**: `yara-x`, `yara-python`, `pefile`, `LIEF`, `PyMuPDF`, Python `ast`, `dnspython`, `cryptography`, `httpx`, `python-whois`.
- **Reporting**: ReportLab (vector charts + tables + topology preview + 13 sections).
- **Virtualization**: Windows Hyper-V PowerShell (`Private` vSwitch, checkpoints, Ghidra, x64dbg, DIE, PE-bear, FLOSS, Sysmon, FakeNet-NG, Wireshark, Volatility 3).

---

## Slide 6 — Malware Investigation Workflow
1. **Create / Select Investigation Case** (`SRE-YYYYMMDD-XXXX`).
2. **Infrastructure Triage**: Bulk inspect suspect URLs -> correlate DNS, RDAP, ASN, TLS, redirects.
3. **Graph Pivoting**: Inspect entity clusters in VTGraph Explorer and expand suspicious nodes.
4. **Static Audit**: Quarantine suspicious archives, scripts, documents, or PE files; scan with YARA-X & AST rules.
5. **OSINT Enrichment**: Collect `crt.sh`, public GitHub, open threat feed hits, and search dorks.
6. **Dynamic Isolation**: Queue suspect sample to Hyper-V SandboxVM (`Clean-Baseline` snapshot) and ingest FakeNet-NG/Sysmon telemetry.
7. **Dataset & Reporting**: Store verified labels and export the 13-section PDF + CSV/JSON findings.

---

## Slide 7 — URL & Infrastructure Intelligence Demo
- **Demo Target**: `demo/demo_targets.txt` (`https://example.com`, `https://www.iana.org`).
- **Live Walkthrough**:
  - Open **URL Intelligence**, run Bulk Analysis with all enrichment options enabled.
  - Inspect `A/AAAA/MX/NS/TXT/CNAME/SOA` DNS records, Team Cymru ASN (`AS15133` / `AS...`), X.509 certificate SHA-256 fingerprint, and HTTP status/headers in **Infrastructure Explorer**.
  - Demonstrate automatic correlation detection when multiple domains resolve to shared IPs or certificates.

---

## Slide 8 — VTGraph Relationship Explorer Demo
- Navigate to **VTGraph Explorer**.
- Show color-coded entity topology (`domain`, `ip`, `asn`, `ssl_cert`, `file`, `yara_rule`, `osint_source`).
- Click a domain or IP node -> inspect metadata panel -> click **Expand & Pivot Node** to enrich relationships dynamically.
- Switch layouts (`CoSE` -> `Breadthfirst`), filter by severity, and export GraphML / JSON / PNG.

---

## Slide 9 — Source Code & Static File Analysis Demo
- **Demo Artifacts**: `demo/sample_audit_target.py` and `demo/sample_suspicious_archive.zip` (strictly harmless educational fixtures).
- Upload `sample_suspicious_archive.zip` via drag-and-drop in **Source Code Scanner**:
  - Demonstrates Zip-Slip validation, multi-language detection (Python, JS, Bash), dynamic `eval`/`atob`/`b64decode` findings, persistence keyword detection, and hardcoded TEST-NET IP/URL extraction.
- Upload `sample_audit_target.py` in **File Analyzer**:
  - Shows `SHA-256`/`SHA-1`/`MD5`, entropy, `YARA-X` rule matches, extracted IOCs, and quarantine path.

---

## Slide 10 — OSINT Intelligence Demo
- Navigate to **OSINT Intelligence**, query `example.com`.
- Show clean separation between:
  - `GENERATED DORK`: Google/GitHub/crt.sh search dorks synthesized for analyst pivots.
  - `REAL OBSERVED`: Live public DNS, RDAP, `crt.sh` SANs, public GitHub repos, and URLhaus/Feodo/OpenPhish matches.
  - `UNAVAILABLE`: Explicit boundary marker for dark-web gateways not configured locally (zero fabricated intel).

---

## Slide 11 — Dataset & Automated Labeling Demo (1M Scale)
- **Demo Corpus**: `demo/sample_dataset_1000.jsonl` (1,000 safe synthetic records with SHA-256 hashes, family tags, and 25% unlabeled gaps).
- Open **Malware Dataset**: import `sample_dataset_1000.jsonl` via chunked streaming ingestion (`< 1s`), inspect capacity bar (1,000,000 target), filter by verdict/family.
- Open **Automated Labeling**: run **Batch Auto-Labeler** -> verify a sample manually as `malicious` (`Emotet`) -> inspect the immutable **Label History Audit Trail** proving automated predictions never overwrite verified ground truth.

---

## Slide 12 — Hyper-V Malware Analysis Lab
- Show **Hyper-V Lab** status panel probing host `Get-VM` / `Get-VMSwitch` safely.
- Walk through the 4 PowerShell automation scripts (`hyperv/01`–`04`) establishing `SentinelRE-Isolated` (`Private` switch), `AnalysisVM`, and `SandboxVM` snapshot rollback.
- Queue a controlled job manifest and submit sample FakeNet-NG/Sysmon telemetry JSON to demonstrate dynamic IOC ingestion into the active case.

---

## Slide 13 — PDF Reporting Demo
- Open **Investigation History**, add analyst notes, save.
- Open **Reports**, click **Generate 13-Section PDF Report**.
- Download and showcase the ReportLab PDF containing all 13 sections, severity bar chart, graph topology diagram, IOC tables, and mitigation steps, alongside CSV and JSON exports.

---

## Slide 14 — Testing Results
- Automated pytest suite (`9/9 passed`) covering SSRF guards, bulk URL correlation, VTGraph build/export, multi-language source scanner, Zip-Slip rejection, PE binary header/RWX/YARA-X inspection, PDF active marker detection, OSINT deduplication, 2,600-row chunked dataset ingestion/dedup/auto-labeling/verification, Hyper-V job & telemetry flow, and 13-section PDF generation.
- TypeScript + Vite production frontend build succeeded cleanly with zero compile errors.
- Live localhost server & SPA + API smoke verification passed (`200 OK`).

---

## Slide 15 — Limitations & Future Development
- **Current Limitations**:
  - Passive historical DNS relies on RDAP events & CT logs unless connected to a local passive DNS archive.
  - Live OSINT sources depend on workstation internet access and unauthenticated public rate limits (e.g., GitHub API).
  - Hyper-V dynamic execution requires Windows Pro/Enterprise with Hyper-V enabled and guest VM images provisioned.
- **Future Roadmap**:
  - Headless Ghidra decompilation bridge inside `AnalysisVM`.
  - Optional PostgreSQL + Redis/Celery worker pool for distributed 10M+ sample clustering.
  - Supervised ML malware classifier trained exclusively on `label_status = 'verified'` dataset records.

---

## Slide 16 — Conclusion
- **SentinelRE** delivers a cohesive, modular, 100% locally hosted Malware Audit & Reverse Engineering Intelligence Platform built within a structured 7-day engineering roadmap.
- Every UI module connects to real backend analysis engines, preserves strict non-execution host security, enforces transparent data provenance, and generates executive-ready forensic documentation.
