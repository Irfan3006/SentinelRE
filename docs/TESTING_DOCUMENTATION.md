# SentinelRE — Testing & Verification Documentation

## 1. Test Scope & Environment

- **Platform**: Windows 11 Pro (`10.0.22631`, 64-bit)
- **Backend Runtime**: Python `3.12.13` (`.venv`)
- **Frontend Runtime**: Node `v24.13.0`, Vite `v6.4.6`, TypeScript `5.7.2`
- **Database Isolation**: Pytest tests run against an isolated temporary SQLite WAL database (`conftest.py`) and temporary quarantine/report directories; live end-to-end smoke checks run against a live `uvicorn` HTTP instance on `127.0.0.1:8011`.

---

## 2. Automated Backend Pytest Matrix (`9/9 Passed`)

Command executed:
```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\pytest.exe -v
```

| Test Module | Test Case | Verified Behaviors | Outcome |
|---|---|---|---|
| `test_url_infra_and_graph.py` | `test_ssrf_guard_blocks_internal_targets` | Blocks `127.0.0.1`, `169.254.169.254`, and `file://` schemes | **PASSED** |
| `test_url_infra_and_graph.py` | `test_bulk_url_correlation_and_vtgraph_pipeline` | Bulk multi-URL processing, shared IP & shared TLS cert correlation, VTGraph node/edge population, GraphML export | **PASSED** |
| `test_static_and_source_scanner.py` | `test_source_upload_and_yara_detection` | Python source upload, AST/pattern rules (`PY_DYNAMIC_EXEC`), hardcoded URL/IP extraction, `yara-x` matching | **PASSED** |
| `test_static_and_source_scanner.py` | `test_zip_slip_rejected_and_safe_zip_accepted` | Rejects `../../evil.py` Zip-Slip traversal (`HTTP 400`); safely audits valid `.ps1`/`.php` ZIP | **PASSED** |
| `test_static_and_source_scanner.py` | `test_pdf_document_static_inspection` | Parses PDF via PyMuPDF and detects `/OpenAction` and `/JavaScript` active indicators | **PASSED** |
| `test_pe_and_dashboard.py` | `test_pe_binary_analysis_and_dashboard_endpoints` | Parses PE header via `pefile` + `LIEF`, flags RWX section, matches `PE_Process_Injection_APIs`, validates `/api/dashboard/overview`, `/api/health`, `/api/settings/yara-rules` | **PASSED** |
| `test_osint_dataset_hyperv_reports.py` | `test_osint_collection_dorks_and_deduplication` | Generates search dork queries, records DNS/RDAP provenance, deduplicates repeated runs | **PASSED** |
| `test_osint_dataset_hyperv_reports.py` | `test_dataset_chunked_ingestion_dedup_autolabel_and_verification` | Ingests 2,600 JSONL records (>1 chunk) with 10 duplicate rejections, auto-labels 2,600 records, verifies manual label separation & `label_history` audit trail | **PASSED** |
| `test_osint_dataset_hyperv_reports.py` | `test_hyperv_job_and_13_section_pdf_report` | Queues Hyper-V job (`ready_for_vm`), ingests dynamic behavioral telemetry, generates valid `%PDF-` 13-section ReportLab PDF + JSON + CSV exports | **PASSED** |

Total observed result: **`9 passed in 2.76s`**.

---

## 3. Frontend TypeScript & Vite Production Build

Command executed:
```powershell
cd frontend
npm run build
```
Observed result: **`tsc -b && vite build` exited with code `0`** (`2016 modules transformed`, `dist/index.html`, `dist/assets/*.css`, `dist/assets/*.js` built in `5.84s`).

---

## 4. Live Uvicorn End-to-End Integration Smoke Check

Running a real `uvicorn app.main:app --host 127.0.0.1 --port 8011` instance and exercising live HTTP calls across the demo artifacts produced:
- `GET /` (Bundled React SPA): `200 OK` (`556` bytes HTML shell)
- `POST /api/scanner/upload` (`demo/sample_suspicious_archive.zip`): `200 OK` (`3` audited files, `6` source findings)
- `POST /api/dataset/import` (`demo/sample_dataset_1000.jsonl`): `200 OK` (`1000` records inserted)
- `POST /api/dataset/auto-label`: `200 OK` (`1000` records processed)
- `GET /api/hyperv/status`: `200 OK` (`lab_mode: not_provisioned` accurately detected on host without Hyper-V role)
- `POST /api/reports/{id}/generate-pdf` & `GET /api/reports/download/...`: `200 OK`, valid `%PDF-` binary (`7,587` bytes)
- `GET /api/dashboard/overview`: `200 OK` with consistent aggregated KPIs.
