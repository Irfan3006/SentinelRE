from __future__ import annotations

import csv
import io
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import func, or_, text
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models.dataset import DatasetBatch, DatasetRecord, LabelHistory
from app.utils.helpers import dumps_json, loads_json


VALID_VERDICTS = {"malicious", "suspicious", "benign", "unknown"}

# Deterministic heuristic classification rules for automated suggestion (never overwrites analyst ground truth)
FAMILY_HEURISTICS: list[tuple[str, str, re.Pattern[str], float]] = [
    ("Emotet", "trojan_loader", re.compile(r"\b(emotet|heodo|epoch[1-5])\b", re.I), 0.90),
    ("TrickBot", "banking_trojan", re.compile(r"\b(trickbot|trickster)\b", re.I), 0.90),
    ("QakBot", "trojan_loader", re.compile(r"\b(qakbot|qbot|pinkslipbot)\b", re.I), 0.90),
    ("AgentTesla", "infostealer", re.compile(r"\b(agenttesla|agent_tesla|negasteal)\b", re.I), 0.92),
    ("RedLine", "infostealer", re.compile(r"\b(redline|redline_stealer)\b", re.I), 0.91),
    ("LummaStealer", "infostealer", re.compile(r"\b(lumma|lummac2)\b", re.I), 0.91),
    ("LockBit", "ransomware", re.compile(r"\b(lockbit|lockbit3)\b", re.I), 0.93),
    ("CobaltStrike", "c2_framework", re.compile(r"\b(cobaltstrike|beacon|malleable)\b", re.I), 0.88),
    ("Mirai", "botnet", re.compile(r"\b(mirai|gafgyt|bashlite)\b", re.I), 0.90),
    ("AsyncRAT", "rat", re.compile(r"\b(asyncrat|njrat|remcos|quasar)\b", re.I), 0.89),
    ("GenericWebshell", "webshell", re.compile(r"\b(webshell|c99|b374k|china_chopper)\b", re.I), 0.86),
    ("PhishingLure", "phishing", re.compile(r"\b(phish|credential_harvest|spoof_login)\b", re.I), 0.82),
]

MALICIOUS_KEYWORDS_RE = re.compile(r"\b(malicious|malware|trojan|ransomware|stealer|rat|botnet|backdoor|dropper|loader|c2|exploit|webshell|phishing|worm)\b", re.I)
BENIGN_KEYWORDS_RE = re.compile(r"\b(benign|clean|legitimate|signed_vendor|microsoft_signed|false_positive|allowlist)\b", re.I)


def normalize_dataset_row(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize heterogeneous CSV/JSON/JSONL fields into canonical 1M-ready schema."""
    sha256 = str(raw.get("sha256") or raw.get("hash") or raw.get("file_hash") or "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        return None

    sha1 = str(raw.get("sha1") or "").strip().lower()
    if sha1 and not re.fullmatch(r"[a-f0-9]{40}", sha1):
        sha1 = ""
    md5 = str(raw.get("md5") or "").strip().lower()
    if md5 and not re.fullmatch(r"[a-f0-9]{32}", md5):
        md5 = ""

    raw_iocs = raw.get("iocs") or raw.get("ioc") or []
    if isinstance(raw_iocs, str):
        iocs = [x.strip() for x in re.split(r"[;|,]", raw_iocs) if x.strip()]
    elif isinstance(raw_iocs, list):
        iocs = [str(x).strip() for x in raw_iocs if str(x).strip()]
    else:
        iocs = []

    raw_tags = raw.get("tags") or raw.get("labels") or []
    if isinstance(raw_tags, str):
        tags = [x.strip().lower() for x in re.split(r"[;|,]", raw_tags) if x.strip()]
    elif isinstance(raw_tags, list):
        tags = [str(x).strip().lower() for x in raw_tags if str(x).strip()]
    else:
        tags = []

    primary_ioc = str(raw.get("primary_ioc") or (iocs[0] if iocs else "") or raw.get("url") or raw.get("domain") or raw.get("ip") or "").strip()[:512]
    sample_name = str(raw.get("sample_name") or raw.get("filename") or raw.get("name") or sha256[:16]).strip()[:255]
    file_type = str(raw.get("file_type") or raw.get("type") or "unknown").strip().lower()[:64]
    source_feed = str(raw.get("source_feed") or raw.get("source") or "bulk_import").strip()[:128]
    try:
        file_size = max(0, int(raw.get("file_size") or raw.get("size") or 0))
    except Exception:
        file_size = 0

    hint_verdict = str(raw.get("verdict") or raw.get("auto_verdict") or "").strip().lower()
    hint_family = str(raw.get("family") or raw.get("malware_family") or "").strip()[:128]
    hint_category = str(raw.get("category") or raw.get("malware_category") or "").strip()[:128]

    auto_verdict = hint_verdict if hint_verdict in VALID_VERDICTS else "unknown"
    metadata = {k: v for k, v in raw.items() if k not in {"sha256", "sha1", "md5", "iocs", "tags"}}

    return {
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5,
        "sample_name": sample_name,
        "file_type": file_type,
        "file_size": file_size,
        "source_feed": source_feed,
        "primary_ioc": primary_ioc,
        "iocs_json": dumps_json(iocs[:50]),
        "tags_json": dumps_json(sorted(set(tags))[:30]),
        "metadata_json": dumps_json({"imported_family_hint": hint_family, "imported_category_hint": hint_category, **metadata}),
        "auto_verdict": auto_verdict,
        "auto_family": hint_family,
        "auto_category": hint_category,
        "auto_confidence": 0.7 if auto_verdict != "unknown" else 0.0,
        "auto_rationale": "Imported feed hint (unverified)" if auto_verdict != "unknown" else "",
        "label_status": "auto_suggested" if auto_verdict != "unknown" else "unlabeled",
        "verified_verdict": "",
        "verified_family": "",
        "verified_category": "",
        "verified_by": "",
    }


def _iter_records_from_bytes(file_bytes: bytes, file_format: str) -> Iterator[dict[str, Any]]:
    text_stream = io.StringIO(file_bytes.decode("utf-8", errors="replace"))
    fmt = file_format.lower().lstrip(".")
    if fmt == "csv":
        reader = csv.DictReader(text_stream)
        for row in reader:
            yield dict(row)
    elif fmt == "jsonl":
        for line in text_stream:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    yield obj
            except Exception:
                yield {}
    elif fmt == "json":
        try:
            parsed = json.loads(text_stream.getvalue())
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict):
                        yield item
            elif isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
                for item in parsed["records"]:
                    if isinstance(item, dict):
                        yield item
        except Exception:
            return
    else:
        raise ValueError(f"Unsupported dataset format: {file_format}. Expected csv, json, or jsonl.")


def ingest_dataset_stream(
    db: Session,
    filename: str,
    file_bytes: bytes,
    file_format: str | None = None,
    chunk_size: int = 800,
) -> dict[str, Any]:
    """Streaming chunked ingestion engineered for up to 1M+ records with SHA-256 deduplication."""
    t0 = time.perf_counter()
    fmt = (file_format or filename.rsplit(".", 1)[-1]).lower()
    batch = DatasetBatch(filename=filename, file_format=fmt, status="processing")
    db.add(batch)
    db.flush()

    total_rows = 0
    inserted_rows = 0
    rejected_rows = 0
    chunk: list[dict[str, Any]] = []
    seen_in_batch: set[str] = set()
    now_dt = datetime.now(timezone.utc)
    is_sqlite = db.bind is not None and db.bind.dialect.name == "sqlite"

    def _flush_chunk(rows_chunk: list[dict[str, Any]]) -> int:
        if not rows_chunk:
            return 0
        if is_sqlite:
            # Stay safely under SQLite SQLITE_MAX_VARIABLE_NUMBER (32,766 params / ~24 cols <= 1000 rows)
            inserted = 0
            for start in range(0, len(rows_chunk), 800):
                sub = rows_chunk[start : start + 800]
                stmt = sqlite_insert(DatasetRecord).values(sub).on_conflict_do_nothing(index_elements=["sha256"])
                res = db.execute(stmt)
                inserted += max(0, int(res.rowcount or 0))
            return inserted
        # PostgreSQL / generic fallback
        existing = {
            r[0]
            for r in db.query(DatasetRecord.sha256)
            .filter(DatasetRecord.sha256.in_([x["sha256"] for x in rows_chunk]))
            .all()
        }
        new_rows = [x for x in rows_chunk if x["sha256"] not in existing]
        if new_rows:
            db.bulk_insert_mappings(DatasetRecord, new_rows)
        return len(new_rows)

    for raw_row in _iter_records_from_bytes(file_bytes, fmt):
        total_rows += 1
        norm = normalize_dataset_row(raw_row)
        if not norm:
            rejected_rows += 1
            continue
        if norm["sha256"] in seen_in_batch:
            continue
        seen_in_batch.add(norm["sha256"])
        norm["batch_id"] = batch.id
        norm["created_at"] = now_dt
        norm["updated_at"] = now_dt
        chunk.append(norm)

        if len(chunk) >= chunk_size:
            inserted_rows += _flush_chunk(chunk)
            chunk.clear()

    if chunk:
        inserted_rows += _flush_chunk(chunk)
        chunk.clear()

    duplicate_rows = max(0, total_rows - rejected_rows - inserted_rows)
    duration_ms = int((time.perf_counter() - t0) * 1000)

    batch.total_rows = total_rows
    batch.inserted_rows = inserted_rows
    batch.duplicate_rows = duplicate_rows
    batch.rejected_rows = rejected_rows
    batch.duration_ms = duration_ms
    batch.status = "completed"
    db.commit()

    return {
        "batch_id": batch.id,
        "filename": filename,
        "format": fmt,
        "total_rows": total_rows,
        "inserted_rows": inserted_rows,
        "duplicate_rows": duplicate_rows,
        "rejected_rows": rejected_rows,
        "duration_ms": duration_ms,
    }


def predict_record_label(rec: DatasetRecord) -> tuple[str, str, str, float, str]:
    """Deterministic multi-signal automated classifier returning (verdict, family, category, confidence, rationale)."""
    corpus = " ".join([
        rec.sample_name or "",
        rec.source_feed or "",
        rec.primary_ioc or "",
        rec.tags_json or "",
        rec.metadata_json or "",
        rec.auto_family or "",
        rec.auto_category or "",
    ])

    matched_family = ""
    matched_cat = ""
    family_conf = 0.0
    reasons: list[str] = []

    for fam, cat, pat, conf in FAMILY_HEURISTICS:
        if pat.search(corpus):
            matched_family = fam
            matched_cat = cat
            family_conf = conf
            reasons.append(f"Matched signature pattern for family '{fam}' ({cat})")
            break

    if matched_family:
        return "malicious", matched_family, matched_cat, family_conf, "; ".join(reasons)

    if BENIGN_KEYWORDS_RE.search(corpus):
        return "benign", "", "clean_software", 0.82, "Matched benign/allowlist/signed metadata signal"

    if MALICIOUS_KEYWORDS_RE.search(corpus):
        cat = "malware_generic"
        for candidate_cat in ("ransomware", "stealer", "trojan", "botnet", "webshell", "phishing", "backdoor", "loader"):
            if candidate_cat in corpus.lower():
                cat = candidate_cat
                break
        return "malicious", rec.auto_family or "UnclassifiedMalware", cat, 0.78, f"Matched malicious indicator terminology ({cat})"

    if rec.primary_ioc or rec.file_type in {"exe", "dll", "ps1", "vbs", "elf", "docm"}:
        return "suspicious", "", "needs_triage", 0.52, "Suspicious executable/script filetype or associated network IOC requires analyst triage"

    return "unknown", "", "unclassified", 0.25, "Insufficient heuristic signals; queued for analyst review"


def run_automated_labeling_batch(db: Session, batch_limit: int = 5000, only_unlabeled: bool = True) -> dict[str, Any]:
    """Run automated labeling suggestions strictly without modifying analyst-verified ground truth."""
    q = db.query(DatasetRecord).filter(DatasetRecord.label_status != "verified")
    if only_unlabeled:
        q = q.filter(or_(DatasetRecord.label_status == "unlabeled", DatasetRecord.auto_verdict == "unknown"))

    records = q.order_by(DatasetRecord.id.asc()).limit(batch_limit).all()
    labeled_count = 0
    verdict_counts: dict[str, int] = {"malicious": 0, "suspicious": 0, "benign": 0, "unknown": 0}
    now_dt = datetime.now(timezone.utc)

    for rec in records:
        verdict, fam, cat, conf, rationale = predict_record_label(rec)
        prev_v = rec.auto_verdict
        prev_f = rec.auto_family
        rec.auto_verdict = verdict
        rec.auto_family = fam
        rec.auto_category = cat
        rec.auto_confidence = conf
        rec.auto_rationale = rationale
        rec.label_status = "auto_suggested"
        rec.updated_at = now_dt
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        labeled_count += 1

        db.add(LabelHistory(
            record_id=rec.id,
            actor="auto-labeler-v1",
            change_type="auto_label",
            previous_verdict=prev_v,
            new_verdict=verdict,
            previous_family=prev_f,
            new_family=fam,
            confidence=conf,
            notes=rationale,
        ))

    db.commit()
    return {
        "processed_records": labeled_count,
        "verdict_breakdown": verdict_counts,
        "note": "Automated predictions never overwrite analyst-verified labels.",
    }


def verify_dataset_record(
    db: Session,
    record_id: int,
    verified_verdict: str,
    verified_family: str,
    verified_category: str,
    verified_by: str,
    notes: str = "",
) -> DatasetRecord:
    rec = db.query(DatasetRecord).filter(DatasetRecord.id == record_id).first()
    if not rec:
        raise ValueError("Dataset record not found")

    prev_v = rec.verified_verdict or rec.auto_verdict
    prev_f = rec.verified_family or rec.auto_family

    rec.verified_verdict = verified_verdict
    rec.verified_family = verified_family.strip()
    rec.verified_category = verified_category.strip()
    rec.verified_by = verified_by.strip() or "senior-analyst"
    rec.verified_at = datetime.now(timezone.utc)
    rec.label_status = "verified"

    db.add(LabelHistory(
        record_id=rec.id,
        actor=rec.verified_by,
        change_type="manual_verify",
        previous_verdict=prev_v,
        new_verdict=verified_verdict,
        previous_family=prev_f,
        new_family=rec.verified_family,
        confidence=1.0,
        notes=notes or "Verified by malware analyst",
    ))
    db.commit()
    db.refresh(rec)
    return rec


def get_dataset_stats(db: Session) -> dict[str, Any]:
    total = db.query(func.count(DatasetRecord.id)).scalar() or 0
    verified = db.query(func.count(DatasetRecord.id)).filter(DatasetRecord.label_status == "verified").scalar() or 0
    auto_suggested = db.query(func.count(DatasetRecord.id)).filter(DatasetRecord.label_status == "auto_suggested").scalar() or 0
    unlabeled = db.query(func.count(DatasetRecord.id)).filter(DatasetRecord.label_status == "unlabeled").scalar() or 0

    verdict_rows = db.query(DatasetRecord.auto_verdict, func.count(DatasetRecord.id)).group_by(DatasetRecord.auto_verdict).all()
    family_rows = (
        db.query(DatasetRecord.auto_family, func.count(DatasetRecord.id))
        .filter(DatasetRecord.auto_family != "")
        .group_by(DatasetRecord.auto_family)
        .order_by(func.count(DatasetRecord.id).desc())
        .limit(10)
        .all()
    )
    batches = db.query(DatasetBatch).order_by(DatasetBatch.id.desc()).limit(10).all()

    return {
        "total_records": total,
        "target_capacity": 1_000_000,
        "verified_count": verified,
        "auto_suggested_count": auto_suggested,
        "unlabeled_count": unlabeled,
        "auto_verdict_distribution": {v or "unknown": c for v, c in verdict_rows},
        "top_families": [{"family": f, "count": c} for f, c in family_rows],
        "recent_batches": [
            {
                "id": b.id,
                "filename": b.filename,
                "file_format": b.file_format,
                "total_rows": b.total_rows,
                "inserted_rows": b.inserted_rows,
                "duplicate_rows": b.duplicate_rows,
                "rejected_rows": b.rejected_rows,
                "duration_ms": b.duration_ms,
                "created_at": b.created_at.isoformat(),
            }
            for b in batches
        ],
    }


def export_dataset_records(db: Session, fmt: str = "jsonl", only_verified: bool = False, limit: int = 50000) -> str:
    q = db.query(DatasetRecord)
    if only_verified:
        q = q.filter(DatasetRecord.label_status == "verified")
    rows = q.order_by(DatasetRecord.id.asc()).limit(limit).all()

    def _to_dict(r: DatasetRecord) -> dict[str, Any]:
        return {
            "id": r.id,
            "sha256": r.sha256,
            "sha1": r.sha1,
            "md5": r.md5,
            "sample_name": r.sample_name,
            "file_type": r.file_type,
            "file_size": r.file_size,
            "source_feed": r.source_feed,
            "primary_ioc": r.primary_ioc,
            "iocs": loads_json(r.iocs_json, []),
            "tags": loads_json(r.tags_json, []),
            "auto_verdict": r.auto_verdict,
            "auto_family": r.auto_family,
            "auto_category": r.auto_category,
            "auto_confidence": r.auto_confidence,
            "label_status": r.label_status,
            "verified_verdict": r.verified_verdict,
            "verified_family": r.verified_family,
            "verified_category": r.verified_category,
            "verified_by": r.verified_by,
        }

    if fmt == "csv":
        buf = io.StringIO()
        fieldnames = [
            "id", "sha256", "sha1", "md5", "sample_name", "file_type", "file_size",
            "source_feed", "primary_ioc", "auto_verdict", "auto_family", "auto_category",
            "auto_confidence", "label_status", "verified_verdict", "verified_family",
            "verified_category", "verified_by",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            d = _to_dict(r)
            writer.writerow({k: d[k] for k in fieldnames})
        return buf.getvalue()

    if fmt == "json":
        return json.dumps([_to_dict(r) for r in rows], indent=2)

    return "\n".join(json.dumps(_to_dict(r)) for r in rows)
