# SentinelRE — Analyst User Guide

## Navigation Modules (13 Views)

1. **Dashboard (`/`)**: View real-time KPIs (`Total Investigations`, `URLs Analyzed`, `Files Analyzed`, `Unique IOCs`, `Malware Samples`, `Dataset Records`, `Pending Labeling Tasks`, `Critical Findings`), severity charts, top malware families, and recent cases.
2. **URL Intelligence (`/urls`)**: Paste multiple URLs/domains (one per line) to run interconnected inspection. Highlights shared IP, ASN, and TLS certificate clusters across targets.
3. **Infrastructure Explorer (`/infrastructure`)**: Inspect full DNS record tables (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`), subdomains, RDAP creation/expiry dates, Team Cymru BGP/ASN prefixes, and X.509 TLS certificate attributes.
4. **VTGraph Explorer (`/graph`)**: Explore entity relationships interactively using Cytoscape.js. Click any node to inspect metadata, click **Expand & Pivot Node** to discover live DNS/TLS/cross-case links, filter by severity or keyword, switch layouts (`CoSE`, `Breadthfirst`, `Concentric`, `Circle`), and export JSON, GraphML, or PNG.
5. **Source Code Scanner (`/source-scanner`)**: Drag and drop single scripts (`.py`, `.js`, `.php`, `.ps1`, `.sh`, `.c`, `.cpp`) or `.zip` archives, or submit a public GitHub repo/raw file URL. Review findings ranked from `Critical` to `Informational` with exact file/line snippets and remediation.
6. **File Analyzer (`/file-analyzer`)**: Upload PE executables, PDFs, Office documents, or scripts for quarantine hashing (`SHA-256`, `SHA-1`, `MD5`), entropy, `pefile` + `LIEF` section/import checks, `PyMuPDF` active PDF flags, `YARA-X` matches, and IOC extraction. Queue suspect samples directly to the Hyper-V Lab.
7. **Malware Dataset (`/dataset`)**: Bulk import `CSV`, `JSON`, or `JSONL` corpora (e.g., `demo/sample_dataset_1000.jsonl`). Search by hash, IOC, or family; compare **Auto Prediction** vs. **Verified Label**; export CSV or verified JSONL.
8. **Automated Labeling (`/labeling`)**: Trigger batch heuristic labeling (`Run Batch Auto-Labeler`), review suggestions in the queue, commit analyst-verified ground truth (`malicious`, `suspicious`, `benign`, `unknown`), and inspect the immutable label history audit log.
9. **OSINT Intelligence (`/osint`)**: Run multi-source collection against domains, IPs, URLs, or hashes. View generated search dork queries (`GENERATED DORK`), live feed/CT/RDAP observations (`REAL OBSERVED`), and unavailable sources (`UNAVAILABLE`) transparently.
10. **Hyper-V Lab (`/hyperv`)**: Verify Windows Hyper-V isolation status, queue controlled sandbox job manifests, view provisioning PowerShell scripts, and ingest Sysmon/FakeNet-NG behavioral telemetry JSON back into investigations.
11. **Investigation History (`/investigations`)**: Manage investigation cases, add analyst notes (automatically embedded in PDF reports), and audit every action timestamp.
12. **Reports (`/reports`)**: Generate and download the **13-section ReportLab PDF** report, or export technical findings in JSON and CSV formats.
13. **Settings (`/settings`)**: Toggle live network intelligence/feeds, adjust Hyper-V VM/switch names, and inspect active local YARA rules.
