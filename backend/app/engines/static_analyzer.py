from __future__ import annotations

import hashlib
import math
import re
import zipfile
from collections import Counter
from io import BytesIO
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.config import QUARANTINE_DIR, YARA_RULES_DIR
from app.models.analysis import FileSample
from app.models.investigation import Finding, Investigation
from app.utils.helpers import dumps_json, max_severity, recalculate_investigation_risk, record_audit, upsert_ioc

try:
    import yara_x  # type: ignore
except Exception:
    yara_x = None

try:
    import yara as yara_python  # type: ignore
except Exception:
    yara_python = None

try:
    import pefile  # type: ignore
except Exception:
    pefile = None

try:
    import lief  # type: ignore
except Exception:
    lief = None

try:
    import pymupdf as fitz
except Exception:
    fitz = None


URL_RE = re.compile(r"https?://[A-Za-z0-9.\-_:/?#@!$&'()*+,;=%]+")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|info|biz|ru|cn|tk|xyz|top|cc|pw|edu|gov|local|onion)\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

SUSPICIOUS_PE_IMPORTS = {
    "VirtualAllocEx": ("high", "Remote memory allocation (process injection indicator)"),
    "WriteProcessMemory": ("critical", "Cross-process memory write (process injection)"),
    "CreateRemoteThread": ("critical", "Remote thread creation (process injection)"),
    "NtUnmapViewOfSection": ("critical", "Process hollowing primitive"),
    "SetWindowsHookExA": ("high", "Global hook installation (keylogging/monitoring)"),
    "SetWindowsHookExW": ("high", "Global hook installation (keylogging/monitoring)"),
    "URLDownloadToFileA": ("high", "Native file download primitive"),
    "URLDownloadToFileW": ("high", "Native file download primitive"),
    "WinExec": ("medium", "Legacy command execution API"),
    "ShellExecuteA": ("medium", "Shell command execution"),
    "ShellExecuteW": ("medium", "Shell command execution"),
    "RegSetValueExA": ("medium", "Registry modification (potential persistence)"),
    "RegSetValueExW": ("medium", "Registry modification (potential persistence)"),
    "IsDebuggerPresent": ("medium", "Anti-debugging check"),
    "CheckRemoteDebuggerPresent": ("medium", "Remote debugger detection"),
    "CryptEncrypt": ("low", "Windows CryptoAPI encryption routine"),
}


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = -sum((cnt / total) * math.log2(cnt / total) for cnt in counts.values())
    return round(ent, 3)


def identify_file_type(filename: str, data: bytes) -> tuple[str, str]:
    """Identify binary/script/document type using magic headers + safe extension inspection."""
    ext = Path(filename).suffix.lower()
    if data.startswith(b"MZ"):
        return "application/vnd.microsoft.portable-executable", "PE Executable"
    if data.startswith(b"\x7fELF"):
        return "application/x-elf", "ELF Binary"
    if data.startswith(b"%PDF-"):
        return "application/pdf", "PDF Document"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "application/x-ole-storage", "OLE2 Office Document"
    if data.startswith(b"PK\x03\x04"):
        if ext in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm"}:
            return "application/vnd.openxmlformats-officedocument", f"OOXML Document ({ext})"
        return "application/zip", "ZIP Archive"

    ext_map = {
        ".py": ("text/x-python", "Python Script"),
        ".js": ("application/javascript", "JavaScript Source"),
        ".ts": ("application/typescript", "TypeScript Source"),
        ".php": ("application/x-httpd-php", "PHP Script"),
        ".ps1": ("text/x-powershell", "PowerShell Script"),
        ".sh": ("text/x-shellscript", "Shell Script"),
        ".bat": ("text/plain", "Windows Batch Script"),
        ".c": ("text/x-c", "C Source"),
        ".cpp": ("text/x-c++", "C++ Source"),
        ".h": ("text/x-c", "C/C++ Header"),
        ".json": ("application/json", "JSON Data"),
        ".txt": ("text/plain", "Plain Text"),
    }
    if ext in ext_map:
        return ext_map[ext]
    if b"\x00" not in data[:4096]:
        return "text/plain", "Text / Script"
    return "application/octet-stream", "Binary Blob"


def extract_strings_and_iocs(data: bytes, min_len: int = 5) -> dict[str, Any]:
    """Extract ASCII and UTF-16LE strings plus embedded URLs, IPs, domains, and emails."""
    ascii_strings = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{%d,}" % min_len, data)]
    utf16_strings = [m.decode("utf-16le", errors="ignore") for m in re.findall(rb"(?:[ -~]\x00){%d,}" % min_len, data)]
    combined = ascii_strings + utf16_strings
    joined = "\n".join(combined)

    urls = sorted(set(URL_RE.findall(joined)))[:50]
    ips = sorted({ip for ip in IPV4_RE.findall(joined) if not ip.startswith("0.")})[:50]
    domains = sorted({d.lower() for d in DOMAIN_RE.findall(joined)})[:50]
    emails = sorted(set(EMAIL_RE.findall(joined)))[:30]

    interesting_keywords = ("powershell", "cmd.exe", "reg add", "schtasks", "http://", "https://", "VirtualAlloc", "CreateRemoteThread", "WScript.Shell", "CurrentVersion\\Run", "eval(", "exec(")
    highlighted = [s[:200] for s in combined if any(kw.lower() in s.lower() for kw in interesting_keywords)][:40]

    return {
        "total_strings": len(combined),
        "sample_strings": combined[:40],
        "highlighted_strings": highlighted,
        "extracted_iocs": {
            "urls": urls,
            "ips": ips,
            "domains": domains,
            "emails": emails,
        },
    }


def run_yara_scan(data: bytes) -> dict[str, Any]:
    """Compile and execute local YARA rules using yara-x (primary) or yara-python (fallback)."""
    rule_files = sorted(YARA_RULES_DIR.glob("*.yar"))
    if not rule_files:
        return {"engine": "none", "matches": [], "rule_files": []}

    matches: list[dict[str, Any]] = []
    if yara_x is not None:
        try:
            compiler = yara_x.Compiler()
            for rf in rule_files:
                compiler.add_source(rf.read_text(encoding="utf-8"), origin=rf.name)
            rules = compiler.build()
            scan_res = rules.scan(data)
            for m in scan_res.matching_rules:
                meta = dict(m.metadata) if hasattr(m, "metadata") else {}
                patterns = [p.identifier for p in m.patterns] if hasattr(m, "patterns") else []
                matches.append({
                    "rule": m.identifier,
                    "namespace": getattr(m, "namespace", "default"),
                    "severity": str(meta.get("severity", "high")),
                    "category": str(meta.get("category", "yara_match")),
                    "description": str(meta.get("description", "")),
                    "matched_patterns": patterns,
                })
            return {"engine": "yara-x", "matches": matches, "rule_files": [r.name for r in rule_files]}
        except Exception:
            pass

    if yara_python is not None:
        try:
            filepaths = {rf.stem: str(rf) for rf in rule_files}
            compiled = yara_python.compile(filepaths=filepaths)
            for m in compiled.match(data=data):
                matches.append({
                    "rule": m.rule,
                    "namespace": m.namespace,
                    "severity": str(m.meta.get("severity", "high")),
                    "category": str(m.meta.get("category", "yara_match")),
                    "description": str(m.meta.get("description", "")),
                    "matched_patterns": [str(s.identifier) for s in m.strings] if hasattr(m, "strings") else [],
                })
            return {"engine": "yara-python", "matches": matches, "rule_files": [r.name for r in rule_files]}
        except Exception as exc:
            return {"engine": "error", "matches": [], "error": str(exc), "rule_files": [r.name for r in rule_files]}

    return {"engine": "unavailable", "matches": [], "rule_files": [r.name for r in rule_files]}


def analyze_pe_binary(data: bytes) -> dict[str, Any]:
    """Inspect PE headers, sections, imphash, and suspicious imports via pefile + LIEF."""
    pe_info: dict[str, Any] = {"is_pe": False}
    if not data.startswith(b"MZ"):
        return pe_info

    if pefile is not None:
        try:
            pe = pefile.PE(data=data, fast_load=False)
            sections = []
            high_ent_sections = []
            for sec in pe.sections:
                sec_name = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
                ent = round(sec.get_entropy(), 3)
                is_rwx = bool((sec.Characteristics & 0x20000000) and (sec.Characteristics & 0x80000000))
                sections.append({
                    "name": sec_name,
                    "virtual_size": sec.Misc_VirtualSize,
                    "raw_size": sec.SizeOfRawData,
                    "entropy": ent,
                    "rwx": is_rwx,
                })
                if ent >= 7.2:
                    high_ent_sections.append(sec_name)

            imports: dict[str, list[str]] = {}
            suspicious_apis: list[dict[str, str]] = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode("utf-8", errors="ignore")
                    funcs = []
                    for imp in entry.imports:
                        if imp.name:
                            fname = imp.name.decode("utf-8", errors="ignore")
                            funcs.append(fname)
                            if fname in SUSPICIOUS_PE_IMPORTS:
                                sev, desc = SUSPICIOUS_PE_IMPORTS[fname]
                                suspicious_apis.append({"api": fname, "dll": dll, "severity": sev, "reason": desc})
                    imports[dll] = funcs[:50]

            pe_info.update({
                "is_pe": True,
                "machine": hex(pe.FILE_HEADER.Machine),
                "is_dll": bool(pe.is_dll()),
                "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "imphash": pe.get_imphash(),
                "compile_timestamp": pe.FILE_HEADER.TimeDateStamp,
                "sections": sections,
                "high_entropy_sections": high_ent_sections,
                "imports": imports,
                "suspicious_apis": suspicious_apis,
            })
        except Exception as exc:
            pe_info["pefile_error"] = str(exc)

    if lief is not None:
        try:
            binary = lief.parse(list(data))
            if binary is not None:
                pe_info["lief_format"] = str(binary.format)
                pe_info["has_nx"] = bool(getattr(binary, "has_nx", False))
                pe_info["has_signature"] = bool(getattr(binary, "has_signatures", False))
        except Exception:
            pass

    return pe_info


def analyze_document(filename: str, data: bytes) -> dict[str, Any]:
    """Inspect PDF (via PyMuPDF) or OOXML Office macro structures statically."""
    doc_info: dict[str, Any] = {"is_document": False, "indicators": []}
    if data.startswith(b"%PDF-") and fitz is not None:
        doc_info["is_document"] = True
        doc_info["doc_type"] = "PDF"
        try:
            doc = fitz.open(stream=data, filetype="pdf")
            doc_info["page_count"] = doc.page_count
            doc_info["metadata"] = doc.metadata or {}
            doc_info["embedded_files_count"] = doc.embfile_count()
            raw_text = data.decode("latin1", errors="ignore")
            for marker, sev, desc in (
                ("/JavaScript", "high", "PDF embeds JavaScript payload/action"),
                ("/JS", "high", "PDF contains /JS tag"),
                ("/OpenAction", "high", "PDF defines automatic /OpenAction trigger"),
                ("/Launch", "critical", "PDF defines /Launch external command trigger"),
                ("/EmbeddedFile", "medium", "PDF embeds external file stream"),
            ):
                if marker in raw_text:
                    doc_info["indicators"].append({"marker": marker, "severity": sev, "detail": desc})
            doc.close()
        except Exception as exc:
            doc_info["error"] = str(exc)
    elif data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(BytesIO(data)) as zf:
                names = zf.namelist()
                if any("vbaProject.bin" in n for n in names):
                    doc_info["is_document"] = True
                    doc_info["doc_type"] = "OOXML_Macro_Document"
                    doc_info["indicators"].append({
                        "marker": "vbaProject.bin",
                        "severity": "high",
                        "detail": "Office document contains embedded VBA macro project.",
                    })
        except Exception:
            pass
    elif data.startswith(b"\xd0\xcf\x11\xe0"):
        doc_info["is_document"] = True
        doc_info["doc_type"] = "OLE2_Document"
        if b"Macros" in data or b"VBA" in data:
            doc_info["indicators"].append({"marker": "OLE_VBA", "severity": "high", "detail": "OLE2 document contains VBA macro streams."})
    return doc_info


def quarantine_bytes(sha256: str, data: bytes) -> Path:
    """Persist bytes safely in non-executable quarantine store keyed by SHA-256."""
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    qpath = QUARANTINE_DIR / f"{sha256}.quarantine"
    if not qpath.exists():
        qpath.write_bytes(data)
    return qpath


def analyze_static_file(
    db: Session,
    investigation: Investigation,
    filename: str,
    data: bytes,
    source_origin: str = "upload",
) -> dict[str, Any]:
    """Run complete non-executing static analysis pipeline on an uploaded file or sample."""
    hashes = compute_hashes(data)
    entropy = calculate_entropy(data)
    mime_type, detected_type = identify_file_type(filename, data)
    qpath = quarantine_bytes(hashes["sha256"], data)
    str_res = extract_strings_and_iocs(data)
    yara_res = run_yara_scan(data)
    pe_res = analyze_pe_binary(data)
    doc_res = analyze_document(filename, data)

    findings_to_add: list[tuple[str, str, str, str, str]] = []
    risk_score = 0.0

    if entropy >= 7.2:
        risk_score += 22.0
        findings_to_add.append(("HIGH_ENTROPY", f"High binary/file entropy ({entropy})", "medium", f"Entropy {entropy}/8.0 suggests packing, encryption, or compressed payload.", "Inspect sections or unpack in isolated Hyper-V Analysis VM."))

    for ym in yara_res["matches"]:
        sev = ym.get("severity", "high")
        risk_score += 32.0 if sev == "critical" else 22.0
        findings_to_add.append(("YARA_MATCH", f"YARA match: {ym['rule']}", sev, ym.get("description") or f"Matched YARA rule {ym['rule']}", "Review matched offsets/strings and isolate sample."))

    if pe_res.get("is_pe"):
        for api in pe_res.get("suspicious_apis", []):
            risk_score += 18.0 if api["severity"] == "critical" else 10.0
            findings_to_add.append(("SUSPICIOUS_PE_API", f"PE imports {api['api']} ({api['dll']})", api["severity"], api["reason"], "Inspect call cross-references in Ghidra/x64dbg inside isolated Analysis VM."))
        for sec in pe_res.get("sections", []):
            if sec.get("rwx"):
                risk_score += 20.0
                findings_to_add.append(("RWX_PE_SECTION", f"PE section {sec['name']} is writable & executable", "high", "RWX PE sections commonly indicate self-modifying code or packer stubs.", "Dump unpacked image in isolated Sandbox VM."))

    for ind in doc_res.get("indicators", []):
        risk_score += 25.0
        findings_to_add.append(("DOCUMENT_ACTIVE_CONTENT", f"Document active indicator: {ind['marker']}", ind["severity"], ind["detail"], "Extract and inspect scripts/macros statically before opening."))

    ext_iocs = str_res["extracted_iocs"]
    if ext_iocs["urls"] or ext_iocs["ips"]:
        risk_score += min(20.0, 4.0 * (len(ext_iocs["urls"]) + len(ext_iocs["ips"])))

    risk_score = min(100.0, round(risk_score, 1))
    highest_sev = max_severity(*(f[2] for f in findings_to_add)) if findings_to_add else ("low" if risk_score >= 10 else "informational")

    sample = FileSample(
        investigation_id=investigation.id,
        filename=filename,
        file_size=len(data),
        mime_type=mime_type,
        detected_type=detected_type,
        sha256=hashes["sha256"],
        sha1=hashes["sha1"],
        md5=hashes["md5"],
        entropy=entropy,
        quarantine_path=str(qpath),
        source_origin=source_origin,
        risk_score=risk_score,
        severity=highest_sev,
        pe_info_json=dumps_json(pe_res),
        doc_info_json=dumps_json(doc_res),
        strings_summary_json=dumps_json({
            "total_strings": str_res["total_strings"],
            "sample_strings": str_res["sample_strings"],
            "highlighted_strings": str_res["highlighted_strings"],
        }),
        yara_matches_json=dumps_json(yara_res["matches"]),
        extracted_iocs_json=dumps_json(ext_iocs),
    )
    db.add(sample)
    db.flush()

    for cat, title, sev, desc, rem in findings_to_add:
        db.add(Finding(
            investigation_id=investigation.id,
            module="static_analyzer",
            category=cat,
            title=title,
            severity=sev,
            confidence=0.88,
            description=desc,
            evidence_ref=f"{filename} (sha256:{hashes['sha256'][:16]})",
            remediation=rem,
            data_status="real_observed",
        ))

    upsert_ioc(db, investigation.id, "sha256", hashes["sha256"], severity=highest_sev, confidence=0.95, source_module="static_analyzer", tags=[detected_type])
    for u in ext_iocs["urls"][:25]:
        upsert_ioc(db, investigation.id, "url", u, severity="medium", confidence=0.8, source_module="static_analyzer")
    for ip in ext_iocs["ips"][:25]:
        upsert_ioc(db, investigation.id, "ip", ip, severity="medium", confidence=0.8, source_module="static_analyzer")
    for dom in ext_iocs["domains"][:25]:
        upsert_ioc(db, investigation.id, "domain", dom, severity="low", confidence=0.75, source_module="static_analyzer")

    from app.engines.graph_engine import ingest_infrastructure_into_graph
    ingest_infrastructure_into_graph(db, investigation.id)
    recalculate_investigation_risk(db, investigation)
    record_audit(db, "static_file_analysis", {"filename": filename, "sha256": hashes["sha256"], "risk_score": risk_score}, investigation.id)
    db.commit()

    return {
        "file_sample_id": sample.id,
        "investigation_id": investigation.id,
        "filename": filename,
        "file_size": len(data),
        "mime_type": mime_type,
        "detected_type": detected_type,
        "hashes": hashes,
        "entropy": entropy,
        "quarantine_path": str(qpath),
        "risk_score": risk_score,
        "severity": highest_sev,
        "yara": yara_res,
        "pe_info": pe_res,
        "doc_info": doc_res,
        "strings_summary": {
            "total_strings": str_res["total_strings"],
            "sample_strings": str_res["sample_strings"],
            "highlighted_strings": str_res["highlighted_strings"],
        },
        "extracted_iocs": ext_iocs,
        "findings_count": len(findings_to_add),
    }
