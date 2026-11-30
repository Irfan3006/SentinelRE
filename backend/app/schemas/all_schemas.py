from __future__ import annotations

from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=2, max_length=255)
    description: str = ""
    analyst_notes: str = ""


class InvestigationUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=255)
    description: str | None = None
    status: str | None = None
    analyst_notes: str | None = None


class InvestigationOut(BaseModel):
    id: int
    case_code: str
    title: str
    description: str
    status: str
    risk_score: float
    severity: str
    analyst_notes: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class BulkUrlRequest(BaseModel):
    investigation_id: int | None = None
    investigation_title: str | None = None
    urls: list[str] = Field(..., min_length=1, max_length=100)
    enumerate_subdomains: bool = True
    check_http_headers: bool = True
    check_tls: bool = True
    check_rdap: bool = True


class RepoFetchRequest(BaseModel):
    investigation_id: int | None = None
    investigation_title: str | None = None
    repo_or_file_url: str = Field(..., min_length=8, max_length=1024)


class GraphExpandRequest(BaseModel):
    investigation_id: int
    node_key: str


class OsintSearchRequest(BaseModel):
    investigation_id: int | None = None
    investigation_title: str | None = None
    target: str = Field(..., min_length=2, max_length=512)
    target_type: str = Field(default="auto")  # auto | domain | ip | hash | url | keyword
    include_crtsh: bool = True
    include_github: bool = True
    include_public_feeds: bool = True
    include_rdap: bool = True


class AutoLabelRunRequest(BaseModel):
    batch_limit: int = Field(default=5000, ge=1, le=50000)
    only_unlabeled: bool = True


class VerifyLabelRequest(BaseModel):
    verified_verdict: str = Field(..., pattern="^(malicious|suspicious|benign|unknown)$")
    verified_family: str = Field(default="", max_length=128)
    verified_category: str = Field(default="", max_length=128)
    verified_by: str = Field(default="senior-analyst", max_length=128)
    notes: str = ""


class SandboxJobCreate(BaseModel):
    investigation_id: int
    file_sample_id: int | None = None
    vm_name: str | None = None
    snapshot_name: str | None = None
    vswitch_name: str | None = None
    notes: str = ""


class SandboxTelemetrySubmit(BaseModel):
    status: str = Field(default="completed")
    telemetry: dict[str, Any] = Field(default_factory=dict)
    notes: str = ""


class SettingsUpdateRequest(BaseModel):
    enable_live_network_intel: bool | None = None
    enable_osint_feeds: bool | None = None
    allow_private_fetch_targets: bool | None = None
    hyperv_vswitch_name: str | None = None
    hyperv_analysis_vm: str | None = None
    hyperv_sandbox_vm: str | None = None
    hyperv_sandbox_snapshot: str | None = None
