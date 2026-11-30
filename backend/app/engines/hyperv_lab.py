from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.config import SANDBOX_DROP_DIR, settings
from app.models.analysis import FileSample
from app.models.hyperv import SandboxJob
from app.models.investigation import Finding, Investigation
from app.utils.helpers import dumps_json, loads_json, recalculate_investigation_risk, record_audit, upsert_ioc


def probe_hyperv_environment() -> dict[str, Any]:
    """Inspect Windows host Hyper-V availability, VMs, and isolated virtual switches read-only."""
    status: dict[str, Any] = {
        "hyperv_module_available": False,
        "vms": [],
        "vswitches": [],
        "isolated_vswitch_ready": False,
        "expected_vswitch": settings.hyperv_vswitch_name,
        "expected_analysis_vm": settings.hyperv_analysis_vm,
        "expected_sandbox_vm": settings.hyperv_sandbox_vm,
        "expected_snapshot": settings.hyperv_sandbox_snapshot,
        "lab_mode": "not_provisioned",
        "detail": "",
    }

    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$hasCmd = [bool](Get-Command Get-VM);"
        "if (-not $hasCmd) { @{hasCmd=$false} | ConvertTo-Json -Compress; exit 0 };"
        "$vms = @(Get-VM | Select-Object Name, State, CPUUsage, MemoryAssigned);"
        "$sw = @(Get-VMSwitch | Select-Object Name, SwitchType);"
        "@{hasCmd=$true; vms=$vms; switches=$sw} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            if data.get("hasCmd"):
                status["hyperv_module_available"] = True
                status["vms"] = data.get("vms", [])
                status["vswitches"] = data.get("switches", [])
                sw_names = {s.get("Name") for s in status["vswitches"] if s.get("SwitchType") in {"Private", "Internal"}}
                status["isolated_vswitch_ready"] = settings.hyperv_vswitch_name in sw_names
                vm_names = {v.get("Name") for v in status["vms"]}
                if settings.hyperv_sandbox_vm in vm_names:
                    status["lab_mode"] = "live_hyperv"
                    status["detail"] = "Hyper-V Sandbox VM detected on host."
                else:
                    status["lab_mode"] = "hyperv_ready_vms_unprovisioned"
                    status["detail"] = "Hyper-V cmdlets available; run provisioning scripts in hyperv/ to create AnalysisVM and SandboxVM."
            else:
                status["detail"] = "Hyper-V PowerShell module (Get-VM) not enabled on this Windows host. Using controlled job manifest & script blueprint mode."
        else:
            status["detail"] = proc.stderr.strip() or "Unable to query Hyper-V status."
    except Exception as exc:
        status["detail"] = f"Hyper-V probe unavailable: {exc}"

    return status


def create_sandbox_job(
    db: Session,
    investigation: Investigation,
    file_sample: FileSample | None = None,
    vm_name: str | None = None,
    snapshot_name: str | None = None,
    vswitch_name: str | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """Queue an isolated Hyper-V sandbox analysis manifest without ever executing samples on host."""
    env = probe_hyperv_environment()
    target_vm = vm_name or settings.hyperv_sandbox_vm
    target_snap = snapshot_name or settings.hyperv_sandbox_snapshot
    target_sw = vswitch_name or settings.hyperv_vswitch_name

    mode = "live_hyperv" if env["lab_mode"] == "live_hyperv" else "blueprint_manifest"
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "investigation_case": investigation.case_code,
        "host_safety_guarantee": "Sample remains strictly non-executable on host; transferred only into isolated Hyper-V Sandbox VM via controlled exchange manifest.",
        "vm_name": target_vm,
        "snapshot_name": target_snap,
        "vswitch_name": target_sw,
        "network_policy": "Private/Internal Isolated Switch + FakeNet-NG simulation (No host LAN/WAN bridge)",
        "recommended_tools": ["Sysmon", "Wireshark", "FakeNet-NG", "Volatility 3", "FLOSS", "Ghidra", "x64dbg", "PE-bear", "Detect It Easy"],
        "sample": {
            "id": file_sample.id if file_sample else None,
            "filename": file_sample.filename if file_sample else "manual-sample",
            "sha256": file_sample.sha256 if file_sample else "",
            "quarantine_path": file_sample.quarantine_path if file_sample else "",
        },
    }

    SANDBOX_DROP_DIR.mkdir(parents=True, exist_ok=True)
    job = SandboxJob(
        investigation_id=investigation.id,
        file_sample_id=file_sample.id if file_sample else None,
        vm_name=target_vm,
        snapshot_name=target_snap,
        vswitch_name=target_sw,
        job_mode=mode,
        status="ready_for_vm",
        manifest_json=dumps_json(manifest),
        notes=notes,
    )
    db.add(job)
    db.flush()

    manifest_file = SANDBOX_DROP_DIR / f"sandbox_job_{job.id}.json"
    manifest_file.write_text(dumps_json(manifest), encoding="utf-8")
    job.script_path = f"hyperv/03-Invoke-Sandbox-AnalysisJob.ps1 -JobManifest \"{manifest_file}\""

    record_audit(db, "sandbox_job_queued", {"job_id": job.id, "mode": mode, "vm_name": target_vm}, investigation.id)
    db.commit()
    db.refresh(job)
    return serialize_sandbox_job(job)


def ingest_sandbox_telemetry(
    db: Session,
    job_id: int,
    status: str,
    telemetry: dict[str, Any],
    notes: str = "",
) -> dict[str, Any]:
    """Ingest behavioral telemetry (Sysmon, FakeNet-NG DNS/HTTP, dropped hashes) exported from the Sandbox VM."""
    job = db.query(SandboxJob).filter(SandboxJob.id == job_id).first()
    if not job:
        raise ValueError("Sandbox job not found")

    job.status = status
    job.telemetry_json = dumps_json(telemetry)
    if notes:
        job.notes = notes
    job.updated_at = datetime.now(timezone.utc)

    inv = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
    if inv:
        for domain in telemetry.get("contacted_domains", []):
            upsert_ioc(db, inv.id, "domain", str(domain), severity="high", confidence=0.9, source_module="hyperv_sandbox", tags=["dynamic_fakenet"])
        for ip_addr in telemetry.get("contacted_ips", []):
            upsert_ioc(db, inv.id, "ip", str(ip_addr), severity="high", confidence=0.9, source_module="hyperv_sandbox", tags=["dynamic_sysmon"])
        for proc in telemetry.get("spawned_processes", []):
            db.add(Finding(
                investigation_id=inv.id,
                module="hyperv_sandbox",
                category="DYNAMIC_PROCESS_EXECUTION",
                title=f"Sandbox VM observed process: {proc}",
                severity="high",
                confidence=0.9,
                description=f"Isolated Hyper-V Sandbox VM ({job.vm_name}) recorded process telemetry: {proc}",
                evidence_ref=f"sandbox_job:{job.id}",
                remediation="Review Sysmon Event ID 1 process tree and restore clean VM snapshot.",
                data_status="real_observed",
            ))
        recalculate_investigation_risk(db, inv)

    record_audit(db, "sandbox_telemetry_ingested", {"job_id": job.id, "status": status}, job.investigation_id)
    db.commit()
    db.refresh(job)
    return serialize_sandbox_job(job)


def serialize_sandbox_job(job: SandboxJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "investigation_id": job.investigation_id,
        "file_sample_id": job.file_sample_id,
        "vm_name": job.vm_name,
        "snapshot_name": job.snapshot_name,
        "vswitch_name": job.vswitch_name,
        "job_mode": job.job_mode,
        "status": job.status,
        "script_path": job.script_path,
        "manifest": loads_json(job.manifest_json, {}),
        "telemetry": loads_json(job.telemetry_json, {}),
        "notes": job.notes,
        "created_at": job.created_at.isoformat(),
        "updated_at": job.updated_at.isoformat(),
    }
