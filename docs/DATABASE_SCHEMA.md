# SentinelRE — Database Schema & 1M-Record Scalability Design

## 1. Engine & Tuning

- **Default Localhost Engine**: SQLite 3 with Write-Ahead Logging (`WAL`), `synchronous=NORMAL`, `foreign_keys=ON`, `temp_store=MEMORY`, and a 64 MB page cache (`cache_size=-64000`).
- **Scale-Out Engine**: Fully SQLAlchemy 2.0 ORM/Core compatible with **PostgreSQL 16+** by setting `SENTINEL_DATABASE_URL=postgresql+psycopg://...`.

---

## 2. Core Relational Tables

### Investigations & Evidence Provenance
- `investigations`: `id (PK)`, `case_code (UQ)`, `title`, `description`, `status`, `risk_score`, `severity`, `analyst_notes`, `created_at`, `updated_at`
- `findings`: `id (PK)`, `investigation_id (FK, IDX)`, `module`, `category`, `title`, `severity (IDX)`, `confidence`, `description`, `evidence_ref`, `remediation`, `data_status`, `created_at`
- `iocs`: `id (PK)`, `investigation_id (FK, IDX)`, `ioc_type (IDX)`, `value (IDX)`, `normalized_value (IDX)`, `severity`, `confidence`, `source_module`, `first_seen`, `tags_json`
- `audit_logs`: `id (PK)`, `investigation_id (FK, IDX)`, `actor`, `action`, `details_json`, `created_at`

### URL, Domain, DNS & Infrastructure Intelligence
- `url_analyses`: `id (PK)`, `investigation_id (FK, IDX)`, `original_url`, `normalized_url`, `scheme`, `domain (IDX)`, `port`, `path`, `final_url`, `http_status`, `redirect_chain_json`, `headers_json`, `server_header`, `tls_cert_id (FK)`, `reputation_score`, `risk_level`, `data_status`, `error_detail`, `created_at`
- `domain_intel`: `id (PK)`, `investigation_id (FK, IDX)`, `domain (IDX)`, `registrar`, `whois_created`, `whois_expires`, `rdap_status`, `name_servers_json`, `subdomains_json`, `dns_records_json`, `whois_raw_json`, `historical_dns_json`, `data_status`, `created_at`
- `ip_intel`: `id (PK)`, `investigation_id (FK, IDX)`, `ip_address (IDX)`, `ip_version`, `asn`, `asn_org`, `bgp_prefix`, `country_code`, `ptr_record`, `is_private`, `shared_domains_json`, `data_status`, `created_at`
- `ssl_certs`: `id (PK)`, `investigation_id (FK, IDX)`, `domain (IDX)`, `sha256_fingerprint (IDX)`, `subject`, `issuer`, `not_before`, `not_after`, `san_list_json`, `serial_number`, `is_self_signed`, `is_expired`, `data_status`, `created_at`

### VTGraph Relationship Store
- `graph_nodes`: `id (PK)`, `investigation_id (FK, IDX)`, `node_key (IDX)`, `node_type (IDX)`, `label`, `severity`, `risk_score`, `metadata_json`, `created_at` (Unique constraint on `(investigation_id, node_key)`)
- `graph_edges`: `id (PK)`, `investigation_id (FK, IDX)`, `source_key (IDX)`, `target_key (IDX)`, `relationship (IDX)`, `weight`, `metadata_json`, `created_at` (Unique constraint on `(investigation_id, source_key, target_key, relationship)`)

### Static File & Source Code Inspection
- `file_samples`: `id (PK)`, `investigation_id (FK, IDX)`, `filename`, `file_size`, `mime_type`, `detected_type`, `sha256 (IDX)`, `sha1`, `md5`, `entropy`, `quarantine_path`, `source_origin`, `risk_score`, `severity`, `pe_info_json`, `doc_info_json`, `strings_summary_json`, `yara_matches_json`, `created_at`
- `source_findings`: `id (PK)`, `investigation_id (FK, IDX)`, `file_sample_id (FK, IDX)`, `file_path`, `language`, `line_number`, `rule_id`, `category`, `severity (IDX)`, `confidence`, `snippet`, `description`, `remediation`, `created_at`

### OSINT Intelligence
- `osint_findings`: `id (PK)`, `investigation_id (FK, IDX)`, `query_target (IDX)`, `source_name (IDX)`, `source_type`, `indicator_value`, `indicator_type`, `title`, `summary`, `source_url`, `dork_query`, `confidence`, `dedup_hash (IDX)`, `data_status`, `collected_at`, `raw_evidence_json`

### Malware Dataset Management & Automated Labeling (1,000,000-Record Architecture)
- `dataset_batches`: `id (PK)`, `filename`, `file_format`, `total_rows`, `inserted_rows`, `duplicate_rows`, `rejected_rows`, `status`, `duration_ms`, `created_at`
- `dataset_records`:
  - `id (PK, INTEGER)`
  - `sha256 (VARCHAR(64), UNIQUE NOT NULL)` — Primary deduplication key
  - `sha1 (VARCHAR(40), IDX)`
  - `md5 (VARCHAR(32), IDX)`
  - `sample_name (VARCHAR(255))`
  - `file_type (VARCHAR(64), IDX)`
  - `file_size (BIGINT)`
  - `source_feed (VARCHAR(128), IDX)`
  - `primary_ioc (VARCHAR(512), IDX)`
  - `iocs_json (TEXT)`
  - `tags_json (TEXT)`
  - `metadata_json (TEXT)`
  - **Automated Predictions (never overwrites verified labels)**:
    - `auto_verdict (VARCHAR(32), IDX)` (`malicious` | `suspicious` | `benign` | `unknown`)
    - `auto_family (VARCHAR(128), IDX)`
    - `auto_category (VARCHAR(128), IDX)`
    - `auto_confidence (FLOAT)`
    - `auto_rationale (TEXT)`
  - **Analyst-Verified Ground Truth**:
    - `label_status (VARCHAR(32), IDX)` (`unlabeled` | `auto_suggested` | `verified` | `disputed`)
    - `verified_verdict (VARCHAR(32), IDX)`
    - `verified_family (VARCHAR(128), IDX)`
    - `verified_category (VARCHAR(128), IDX)`
    - `verified_by (VARCHAR(128))`
    - `verified_at (DATETIME)`
  - `batch_id (FK -> dataset_batches.id, IDX)`
  - `created_at (DATETIME, IDX)`
  - `updated_at (DATETIME)`
- `label_history`: `id (PK)`, `record_id (FK -> dataset_records.id, IDX)`, `actor`, `change_type` (`auto_label` | `manual_verify` | `override`), `previous_verdict`, `new_verdict`, `previous_family`, `new_family`, `confidence`, `notes`, `created_at`

### Hyper-V Laboratory
- `sandbox_jobs`: `id (PK)`, `investigation_id (FK, IDX)`, `file_sample_id (FK)`, `vm_name`, `snapshot_name`, `vswitch_name`, `job_mode` (`live_hyperv` | `blueprint_manifest`), `status` (`queued` | `ready_for_vm` | `running` | `completed` | `failed` | `rolled_back`), `script_path`, `manifest_json`, `telemetry_json`, `notes`, `created_at`, `updated_at`

---

## 3. 1,000,000-Record Optimization Strategy

1. **Streaming Generator Ingestion**: Files (`CSV`, `JSON`, `JSONL`) are parsed lazily line-by-line / stream-chunked without loading full multi-hundred-MB payloads into RAM.
2. **Batch Core Upserts**: Chunk size of `2,500` records per transaction using SQLAlchemy Core `INSERT OR IGNORE` (SQLite) / `ON CONFLICT (sha256) DO NOTHING` (PostgreSQL) avoids ORM row-object instantiation overhead.
3. **Strict Separation of Automated vs. Verified Labels**: Querying high-confidence training sets filters directly on indexed `label_status = 'verified'` without risking contamination from heuristic predictions.
4. **Indexed Keyset/Filter Pagination**: Composite & single-column B-Tree indexes on `sha256`, `label_status`, `auto_verdict`, `verified_verdict`, `auto_family`, `verified_family`, and `created_at`.
