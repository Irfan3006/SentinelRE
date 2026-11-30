export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export interface Investigation {
  id: number;
  case_code: string;
  title: string;
  description: string;
  status: string;
  risk_score: number;
  severity: Severity;
  analyst_notes: string;
  created_at: string;
  updated_at: string;
}

export interface DashboardOverview {
  metrics: {
    total_investigations: number;
    urls_analyzed: number;
    files_analyzed: number;
    unique_iocs: number;
    malware_samples: number;
    dataset_records: number;
    pending_labeling_tasks: number;
    critical_findings: number;
  };
  recent_investigations: Investigation[];
  severity_distribution: { severity: string; count: number }[];
  ioc_breakdown: { type: string; count: number }[];
  threat_intel_overview: {
    osint_observed_findings: number;
    sandbox_jobs_total: number;
    top_malware_families: { family: string; count: number }[];
  };
}

export interface GraphPayload {
  investigation_id: number;
  node_count: number;
  edge_count: number;
  nodes: {
    id: string;
    node_type: string;
    label: string;
    severity: Severity;
    risk_score: number;
    metadata: Record<string, unknown>;
  }[];
  edges: {
    id: string;
    source: string;
    target: string;
    relationship: string;
    weight: number;
    metadata: Record<string, unknown>;
  }[];
}

export interface DatasetRecord {
  id: number;
  sha256: string;
  sha1: string;
  md5: string;
  sample_name: string;
  file_type: string;
  file_size: number;
  source_feed: string;
  primary_ioc: string;
  iocs: string[];
  tags: string[];
  auto_verdict: string;
  auto_family: string;
  auto_category: string;
  auto_confidence: number;
  auto_rationale: string;
  label_status: string;
  verified_verdict: string;
  verified_family: string;
  verified_category: string;
  verified_by: string;
  verified_at: string | null;
  created_at: string;
}

export interface SandboxJob {
  id: number;
  investigation_id: number;
  file_sample_id: number | null;
  vm_name: string;
  snapshot_name: string;
  vswitch_name: string;
  job_mode: string;
  status: string;
  script_path: string;
  manifest: Record<string, unknown>;
  telemetry: Record<string, unknown>;
  notes: string;
  created_at: string;
  updated_at: string;
}
