from __future__ import annotations

import ast
import re
import zipfile
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.engines.static_analyzer import analyze_static_file
from app.models.analysis import SourceFinding
from app.models.investigation import Finding, Investigation
from app.utils.helpers import is_safe_public_url, max_severity, recalculate_investigation_risk, record_audit, upsert_ioc


SOURCE_EXT_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".php": "php",
    ".phtml": "php",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".sh": "bash",
    ".bash": "bash",
    ".c": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".h": "c",
    ".hpp": "cpp",
}

URL_PATTERN = re.compile(r"https?://[A-Za-z0-9.\-_:/?#@!$&'()*+,;=%]+")
IP_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|info|biz|ru|cn|tk|xyz|top|cc|pw)\b", re.IGNORECASE)
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")

# Rule catalog: (rule_id, languages_or_all, regex, category, severity, confidence, description, remediation)
SOURCE_RULES: list[tuple[str, set[str], re.Pattern[str], str, str, float, str, str]] = [
    (
        "PY_DYNAMIC_EXEC",
        {"python"},
        re.compile(r"\b(eval|exec|compile)\s*\("),
        "dynamic_code_execution",
        "high",
        0.82,
        "Dynamic Python code execution via eval/exec/compile.",
        "Replace dynamic evaluation with safe structured parsers or explicit dispatch maps.",
    ),
    (
        "PY_UNSAFE_DESERIALIZATION",
        {"python"},
        re.compile(r"\b(pickle\.loads?|marshal\.loads?|yaml\.load\s*\()"),
        "unsafe_deserialization",
        "critical",
        0.9,
        "Unsafe deserialization primitive capable of arbitrary code execution on untrusted input.",
        "Use json.loads or yaml.safe_load instead of pickle/marshal/unsafe yaml.load.",
    ),
    (
        "PY_SHELL_EXECUTION",
        {"python"},
        re.compile(r"(os\.system\s*\(|subprocess\.\w+\s*\([^)]*shell\s*=\s*True)"),
        "command_execution",
        "high",
        0.85,
        "OS shell invocation detected (os.system or subprocess with shell=True).",
        "Invoke subprocess with an argument list and shell=False.",
    ),
    (
        "JS_DYNAMIC_EXEC",
        {"javascript", "typescript"},
        re.compile(r"(\beval\s*\(|new\s+Function\s*\(|child_process\.(?:exec|execSync|spawnSync)\s*\()"),
        "dynamic_code_execution",
        "high",
        0.85,
        "Dynamic JS evaluation or OS command execution via child_process.",
        "Eliminate eval/new Function and sanitize process invocations using execFile with fixed args.",
    ),
    (
        "JS_BASE64_OBFUSCATION",
        {"javascript", "typescript"},
        re.compile(r"(\batob\s*\(|Buffer\.from\s*\([^)]*,\s*['\"]base64['\"]\s*\))"),
        "encoded_payload",
        "medium",
        0.78,
        "Base64 decoding primitive often used to conceal secondary script stages.",
        "Decode and statically inspect payload contents before trusting execution.",
    ),
    (
        "PHP_RCE_EVAL",
        {"php"},
        re.compile(r"\b(eval|assert|system|shell_exec|passthru|proc_open)\s*\("),
        "webshell_or_rce",
        "critical",
        0.9,
        "High-risk PHP code execution / OS command function.",
        "Audit whether user-supplied input reaches execution sink; remove unnecessary shell calls.",
    ),
    (
        "PHP_INFLATE_OBFUSCATION",
        {"php"},
        re.compile(r"(gzinflate|gzuncompress|str_rot13)\s*\(\s*base64_decode"),
        "obfuscated_payload",
        "critical",
        0.94,
        "Classic multi-layer PHP webshell/malware obfuscation chain (gzinflate/base64_decode).",
        "Unwrap encoded layers statically in a non-executing environment to inspect payload intent.",
    ),
    (
        "PS_ENCODED_OR_CRADLE",
        {"powershell"},
        re.compile(r"(-EncodedCommand\b|-enc\b|Invoke-Expression\b|\bIEX\b|DownloadString\b|DownloadFile\b|Net\.WebClient)", re.IGNORECASE),
        "suspicious_powershell",
        "critical",
        0.92,
        "PowerShell encoded command, download cradle, or dynamic Invoke-Expression execution.",
        "Decode base64 UTF-16LE payload and block unauthorized script execution policies.",
    ),
    (
        "PS_EVASION_FLAGS",
        {"powershell"},
        re.compile(r"(-WindowStyle\s+Hidden|-ExecutionPolicy\s+Bypass|-NonInteractive\b|-NoProfile\b)", re.IGNORECASE),
        "defense_evasion",
        "high",
        0.84,
        "PowerShell execution policy bypass or hidden window evasion flag.",
        "Audit script provenance and enforce Constrained Language Mode / signed scripts.",
    ),
    (
        "BASH_REMOTE_PIPE_OR_REVSHELL",
        {"bash"},
        re.compile(r"((?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh\b|/dev/tcp/|nc\s+-[a-zA-Z]*e\b|base64\s+-d\s*\|\s*(?:ba)?sh)"),
        "suspicious_shell_command",
        "critical",
        0.92,
        "Remote script pipe execution or reverse-shell network redirection detected.",
        "Download scripts to disk, verify checksums/signatures, and audit prior to running.",
    ),
    (
        "C_PROCESS_INJECTION_OR_EXEC",
        {"c", "cpp"},
        re.compile(r"\b(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|WinExec|ShellExecute[AW]?)\b"),
        "api_system_call_indicator",
        "critical",
        0.9,
        "Windows process injection or native shell execution API referenced in C/C++ source.",
        "Review binary/source intent; quarantine and inspect inside isolated Hyper-V lab.",
    ),
    (
        "PERSISTENCE_MECHANISM",
        {"all"},
        re.compile(r"(CurrentVersion\\Run|schtasks\s+/create|/etc/cron|systemctl\s+enable|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|Startup)", re.IGNORECASE),
        "persistence_mechanism",
        "high",
        0.86,
        "System persistence indicator (Registry Run key, Scheduled Task, Cron, or Startup path).",
        "Verify whether persistence entry belongs to legitimate installer or malware foothold.",
    ),
]


def _inspect_python_ast(text: str) -> list[dict[str, Any]]:
    """Run Python AST inspection to detect obfuscated calls or dynamic attribute lookups."""
    ast_hits: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ast_hits

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name in {"__import__", "getattr"} and node.args:
                if func_name == "__import__":
                    ast_hits.append({
                        "line": getattr(node, "lineno", 1),
                        "rule_id": "PY_AST_DYNAMIC_IMPORT",
                        "category": "obfuscation",
                        "severity": "medium",
                        "confidence": 0.76,
                        "description": "Dynamic __import__() call detected via Python AST (possible import obfuscation).",
                        "remediation": "Use explicit static import statements.",
                    })
    return ast_hits


def audit_source_text(file_path: str, text: str) -> dict[str, Any]:
    """Scan a single source code file string for static malware/security findings and hardcoded IOCs."""
    ext = Path(file_path).suffix.lower()
    lang = SOURCE_EXT_LANG.get(ext, "generic")
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []

    for rule_id, langs, pat, category, severity, confidence, desc, rem in SOURCE_RULES:
        if "all" not in langs and lang not in langs:
            continue
        for idx, line in enumerate(lines, start=1):
            if pat.search(line):
                findings.append({
                    "file_path": file_path,
                    "language": lang,
                    "line_number": idx,
                    "rule_id": rule_id,
                    "category": category,
                    "severity": severity,
                    "confidence": confidence,
                    "snippet": line.strip()[:240],
                    "description": desc,
                    "remediation": rem,
                })

    # Encoded payload & heavy hex obfuscation checks
    for idx, line in enumerate(lines, start=1):
        if BASE64_BLOB_RE.search(line):
            findings.append({
                "file_path": file_path,
                "language": lang,
                "line_number": idx,
                "rule_id": "ENCODED_BASE64_BLOB",
                "category": "encoded_payload",
                "severity": "medium",
                "confidence": 0.72,
                "snippet": line.strip()[:160],
                "description": "Long Base64-like encoded payload literal detected.",
                "remediation": "Decode payload offline and inspect contents.",
            })
        if HEX_ESCAPE_RE.search(line):
            findings.append({
                "file_path": file_path,
                "language": lang,
                "line_number": idx,
                "rule_id": "HEX_ESCAPE_OBFUSCATION",
                "category": "obfuscation",
                "severity": "high",
                "confidence": 0.84,
                "snippet": line.strip()[:160],
                "description": "Long sequence of hex escape bytes (possible shellcode or string obfuscation).",
                "remediation": "Inspect hex-decoded byte sequence statically.",
            })

    if lang == "python":
        for hit in _inspect_python_ast(text):
            ln = hit["line"]
            snippet = lines[ln - 1].strip()[:200] if 0 < ln <= len(lines) else ""
            findings.append({
                "file_path": file_path,
                "language": lang,
                "line_number": ln,
                "rule_id": hit["rule_id"],
                "category": hit["category"],
                "severity": hit["severity"],
                "confidence": hit["confidence"],
                "snippet": snippet,
                "description": hit["description"],
                "remediation": hit["remediation"],
            })

    # Hardcoded IOC extraction
    urls = sorted(set(URL_PATTERN.findall(text)))[:40]
    ips = sorted({ip for ip in IP_PATTERN.findall(text) if not ip.startswith(("0.", "127."))})[:40]
    domains = sorted({d.lower() for d in DOMAIN_PATTERN.findall(text)})[:40]

    for u in urls:
        findings.append({
            "file_path": file_path,
            "language": lang,
            "line_number": 1,
            "rule_id": "HARDCODED_URL",
            "category": "hardcoded_ioc",
            "severity": "informational",
            "confidence": 0.9,
            "snippet": u[:200],
            "description": f"Hardcoded URL extracted from source: {u}",
            "remediation": "Validate whether external URL is authorized and inspect with URL Intelligence.",
        })
    for ip in ips:
        findings.append({
            "file_path": file_path,
            "language": lang,
            "line_number": 1,
            "rule_id": "HARDCODED_IP",
            "category": "hardcoded_ioc",
            "severity": "low",
            "confidence": 0.85,
            "snippet": ip,
            "description": f"Hardcoded IPv4 address extracted from source: {ip}",
            "remediation": "Verify IP ownership/ASN and correlate in VTGraph Explorer.",
        })

    return {
        "file_path": file_path,
        "language": lang,
        "line_count": len(lines),
        "findings": findings,
        "extracted_iocs": {"urls": urls, "ips": ips, "domains": domains},
    }


def _validate_zip_member(info: zipfile.ZipInfo) -> tuple[bool, str]:
    """Prevent Zip-Slip path traversal and symlink tricks."""
    name = info.filename
    if name.startswith(("/", "\\")) or ":" in name:
        return False, f"Unsafe absolute/drive path in ZIP: {name}"
    parts = PurePosixPath(name.replace("\\", "/")).parts
    if ".." in parts:
        return False, f"Path traversal ('..') rejected in ZIP: {name}"
    # Check symlink flag in Unix external_attr
    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == 0o120000:
        return False, f"Symlink entry rejected in ZIP: {name}"
    return True, "ok"


def scan_uploaded_artifact(
    db: Session,
    investigation: Investigation,
    filename: str,
    data: bytes,
    source_origin: str = "upload",
) -> dict[str, Any]:
    """Analyze a single file OR safely inspect a ZIP archive recursively without host execution."""
    if len(data) > settings.max_upload_bytes:
        raise ValueError(f"File exceeds max upload limit ({settings.max_upload_bytes} bytes)")

    static_res = analyze_static_file(db, investigation, filename, data, source_origin=source_origin)
    sample_id = static_res["file_sample_id"]
    audited_files: list[dict[str, Any]] = []
    all_source_findings: list[dict[str, Any]] = []

    if data.startswith(b"PK\x03\x04") and Path(filename).suffix.lower() == ".zip":
        total_uncompressed = 0
        with zipfile.ZipFile(BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_zip_files:
                raise ValueError(f"ZIP exceeds max allowed entry count ({settings.max_zip_files})")
            for info in infos:
                if info.is_dir():
                    continue
                ok, reason = _validate_zip_member(info)
                if not ok:
                    raise ValueError(reason)
                total_uncompressed += info.file_size
                if total_uncompressed > settings.max_zip_uncompressed_bytes:
                    raise ValueError("ZIP exceeds max decompressed size safety limit (Zip-Bomb protection)")

                member_bytes = zf.read(info.filename)
                if b"\x00" not in member_bytes[:2048]:
                    text = member_bytes.decode("utf-8", errors="replace")
                    res = audit_source_text(info.filename, text)
                    audited_files.append({
                        "file_path": info.filename,
                        "language": res["language"],
                        "line_count": res["line_count"],
                        "findings_count": len(res["findings"]),
                    })
                    all_source_findings.extend(res["findings"])
                else:
                    # Nested binary inside archive -> inspect statically too
                    analyze_static_file(db, investigation, info.filename, member_bytes, source_origin="zip_member")
    elif b"\x00" not in data[:4096]:
        text = data.decode("utf-8", errors="replace")
        res = audit_source_text(filename, text)
        audited_files.append({
            "file_path": filename,
            "language": res["language"],
            "line_count": res["line_count"],
            "findings_count": len(res["findings"]),
        })
        all_source_findings.extend(res["findings"])

    for sf in all_source_findings:
        db.add(SourceFinding(
            investigation_id=investigation.id,
            file_sample_id=sample_id,
            file_path=sf["file_path"][:512],
            language=sf["language"],
            line_number=sf["line_number"],
            rule_id=sf["rule_id"],
            category=sf["category"],
            severity=sf["severity"],
            confidence=sf["confidence"],
            snippet=sf["snippet"],
            description=sf["description"],
            remediation=sf["remediation"],
        ))
        if sf["rule_id"] == "HARDCODED_URL":
            upsert_ioc(db, investigation.id, "url", sf["snippet"], severity="medium", confidence=0.8, source_module="source_auditor")
        elif sf["rule_id"] == "HARDCODED_IP":
            upsert_ioc(db, investigation.id, "ip", sf["snippet"], severity="low", confidence=0.8, source_module="source_auditor")
        elif sf["severity"] in {"critical", "high"}:
            db.add(Finding(
                investigation_id=investigation.id,
                module="source_auditor",
                category=sf["category"],
                title=f"{sf['rule_id']} in {Path(sf['file_path']).name}:{sf['line_number']}",
                severity=sf["severity"],
                confidence=sf["confidence"],
                description=sf["description"],
                evidence_ref=f"{sf['file_path']}:{sf['line_number']}",
                remediation=sf["remediation"],
                data_status="real_observed",
            ))

    if all_source_findings:
        from app.models.analysis import FileSample
        sample_row = db.query(FileSample).filter(FileSample.id == sample_id).first()
        if sample_row:
            high_cnt = sum(1 for s in all_source_findings if s["severity"] in {"critical", "high"})
            med_cnt = sum(1 for s in all_source_findings if s["severity"] == "medium")
            boosted = min(100.0, round(max(sample_row.risk_score, high_cnt * 25.0 + med_cnt * 10.0), 1))
            sample_row.risk_score = boosted
            sample_row.severity = max_severity(sample_row.severity, *(s["severity"] for s in all_source_findings))
            static_res["risk_score"] = boosted
            static_res["severity"] = sample_row.severity

    recalculate_investigation_risk(db, investigation)
    record_audit(db, "source_code_audit", {"filename": filename, "audited_files": len(audited_files), "findings": len(all_source_findings)}, investigation.id)
    db.commit()

    return {
        "static_analysis": static_res,
        "audited_files_count": len(audited_files),
        "audited_files": audited_files,
        "source_findings_count": len(all_source_findings),
        "source_findings": all_source_findings[:200],
    }


def fetch_and_scan_public_repo_or_file(
    db: Session,
    investigation: Investigation,
    repo_or_file_url: str,
) -> dict[str, Any]:
    """Safely fetch a public GitHub repo zipball or public raw file URL and audit statically."""
    raw = repo_or_file_url.strip()
    safe, reason = is_safe_public_url(raw)
    if not safe:
        raise ValueError(f"Blocked URL by SSRF safety policy: {reason}")

    parsed = urlparse(raw)
    target_url = raw
    filename = Path(parsed.path).name or "remote_artifact.txt"

    # Normalize GitHub repository URL -> archive zipball URL
    if parsed.hostname and parsed.hostname.lower() == "github.com":
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) == 2:
            owner, repo = parts[0], parts[1].removesuffix(".git")
            target_url = f"https://api.github.com/repos/{owner}/{repo}/zipball"
            filename = f"{owner}_{repo}.zip"
        elif len(parts) >= 5 and parts[2] == "blob":
            owner, repo, branch = parts[0], parts[1], parts[3]
            file_rel = "/".join(parts[4:])
            target_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file_rel}"
            filename = Path(file_rel).name

    with httpx.Client(timeout=15.0, follow_redirects=True, headers={"User-Agent": "SentinelRE-StaticFetcher/1.0"}) as client:
        resp = client.get(target_url)
        if resp.status_code != 200:
            raise ValueError(f"Upstream fetch failed with HTTP {resp.status_code} for {target_url}")
        if len(resp.content) > settings.max_upload_bytes:
            raise ValueError("Remote artifact exceeds maximum allowed size")
        data = resp.content

    return scan_uploaded_artifact(db, investigation, filename, data, source_origin=f"remote:{raw}")
