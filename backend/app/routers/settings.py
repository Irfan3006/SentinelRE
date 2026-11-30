from __future__ import annotations

from fastapi import APIRouter

from app.config import QUARANTINE_DIR, YARA_RULES_DIR, settings
from app.schemas import SettingsUpdateRequest


router = APIRouter(prefix="/api", tags=["Settings & Health"])


@router.get("/health")
def health_check():
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "host_execution_policy": "STRICT_NON_EXECUTION",
    }


@router.get("/settings")
def get_platform_settings():
    return {
        "app_name": settings.app_name,
        "app_version": settings.app_version,
        "database_url": settings.database_url,
        "quarantine_dir": str(QUARANTINE_DIR),
        "enable_live_network_intel": settings.enable_live_network_intel,
        "enable_osint_feeds": settings.enable_osint_feeds,
        "allow_private_fetch_targets": settings.allow_private_fetch_targets,
        "max_upload_mb": round(settings.max_upload_bytes / (1024 * 1024), 1),
        "hyperv_vswitch_name": settings.hyperv_vswitch_name,
        "hyperv_analysis_vm": settings.hyperv_analysis_vm,
        "hyperv_sandbox_vm": settings.hyperv_sandbox_vm,
        "hyperv_sandbox_snapshot": settings.hyperv_sandbox_snapshot,
    }


@router.patch("/settings")
def update_platform_settings(payload: SettingsUpdateRequest):
    for field, val in payload.model_dump(exclude_none=True).items():
        setattr(settings, field, val)
    return get_platform_settings()


@router.get("/settings/yara-rules")
def list_yara_rules():
    rules = []
    for p in sorted(YARA_RULES_DIR.glob("*.yar")):
        rules.append({"filename": p.name, "size_bytes": p.stat().st_size, "content": p.read_text(encoding="utf-8")})
    return {"rules": rules}
