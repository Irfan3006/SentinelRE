from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
QUARANTINE_DIR = DATA_DIR / "quarantine"
REPORTS_DIR = DATA_DIR / "reports"
EXPORTS_DIR = DATA_DIR / "exports"
SANDBOX_DROP_DIR = DATA_DIR / "sandbox_exchange"
YARA_RULES_DIR = BASE_DIR / "app" / "rules" / "yara"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "SentinelRE Malware Audit & Reverse Engineering Platform"
    app_version: str = "1.0.0"
    host: str = "127.0.0.1"
    port: int = 8000

    database_url: str = f"sqlite:///{(DATA_DIR / 'sentinelre.db').as_posix()}"

    # Security & ingestion limits
    max_upload_bytes: int = 50 * 1024 * 1024  # 50 MB per uploaded sample/archive
    max_zip_uncompressed_bytes: int = 100 * 1024 * 1024  # 100 MB decompressed guard
    max_zip_files: int = 500
    max_dataset_upload_bytes: int = 250 * 1024 * 1024  # 250 MB dataset import
    http_timeout_seconds: float = 8.0
    allow_private_fetch_targets: bool = False  # SSRF guard: keep False by default

    # External public intelligence toggles (strictly free / unauthenticated public sources)
    enable_live_network_intel: bool = True
    enable_osint_feeds: bool = True

    # Hyper-V defaults
    hyperv_vswitch_name: str = "SentinelRE-Isolated"
    hyperv_analysis_vm: str = "SentinelRE-AnalysisVM"
    hyperv_sandbox_vm: str = "SentinelRE-SandboxVM"
    hyperv_sandbox_snapshot: str = "Clean-Baseline"


settings = Settings()


def ensure_runtime_directories() -> None:
    """Create local data, quarantine, report, export, and sandbox exchange folders."""
    for folder in (DATA_DIR, QUARANTINE_DIR, REPORTS_DIR, EXPORTS_DIR, SANDBOX_DROP_DIR, YARA_RULES_DIR):
        folder.mkdir(parents=True, exist_ok=True)
