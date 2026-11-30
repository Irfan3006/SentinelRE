const API_BASE = "/api";

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: options?.body instanceof FormData ? undefined : { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      msg = data.detail || JSON.stringify(data);
    } catch {
      msg = await res.text();
    }
    throw new Error(msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string; app: string; version: string; host_execution_policy: string }>("/health"),
  dashboardOverview: () => request<import("../types").DashboardOverview>("/dashboard/overview"),

  listInvestigations: () => request<import("../types").Investigation[]>("/investigations"),
  createInvestigation: (body: { title: string; description?: string; analyst_notes?: string }) =>
    request<import("../types").Investigation>("/investigations", { method: "POST", body: JSON.stringify(body) }),
  getInvestigation: (id: number) => request<any>(`/investigations/${id}`),
  updateInvestigation: (id: number, body: Record<string, unknown>) =>
    request<import("../types").Investigation>(`/investigations/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteInvestigation: (id: number) => request<void>(`/investigations/${id}`, { method: "DELETE" }),

  bulkAnalyzeUrls: (body: {
    investigation_id?: number;
    investigation_title?: string;
    urls: string[];
    enumerate_subdomains: boolean;
    check_http_headers: boolean;
    check_tls: boolean;
    check_rdap: boolean;
  }) => request<any>("/url-infra/bulk-analyze", { method: "POST", body: JSON.stringify(body) }),
  listInfraRecords: (investigationId?: number) =>
    request<any>(investigationId ? `/url-infra/records?investigation_id=${investigationId}` : "/url-infra/records"),

  getGraph: (investigationId: number, params?: { node_types?: string; min_severity?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.node_types) qs.set("node_types", params.node_types);
    if (params?.min_severity) qs.set("min_severity", params.min_severity);
    if (params?.search) qs.set("search", params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<import("../types").GraphPayload>(`/graph/${investigationId}${suffix}`);
  },
  expandGraphNode: (investigation_id: number, node_key: string) =>
    request<any>("/graph/expand", { method: "POST", body: JSON.stringify({ investigation_id, node_key }) }),

  uploadArtifact: (file: File, investigationId?: number, title?: string) => {
    const fd = new FormData();
    fd.append("file", file);
    if (investigationId !== undefined) fd.append("investigation_id", String(investigationId));
    if (title) fd.append("investigation_title", title);
    return request<any>("/scanner/upload", { method: "POST", body: fd });
  },
  fetchRemoteSource: (body: { investigation_id?: number; investigation_title?: string; repo_or_file_url: string }) =>
    request<any>("/scanner/fetch-url", { method: "POST", body: JSON.stringify(body) }),
  listSamples: (investigationId?: number) =>
    request<any[]>(investigationId ? `/scanner/samples?investigation_id=${investigationId}` : "/scanner/samples"),
  listSourceFindings: (investigationId?: number, severity?: string) => {
    const qs = new URLSearchParams();
    if (investigationId) qs.set("investigation_id", String(investigationId));
    if (severity) qs.set("severity", severity);
    return request<any[]>(`/scanner/source-findings?${qs.toString()}`);
  },

  collectOsint: (body: {
    investigation_id?: number;
    investigation_title?: string;
    target: string;
    target_type: string;
    include_crtsh: boolean;
    include_github: boolean;
    include_public_feeds: boolean;
    include_rdap: boolean;
  }) => request<any>("/osint/collect", { method: "POST", body: JSON.stringify(body) }),
  listOsintFindings: (investigationId?: number) =>
    request<any[]>(investigationId ? `/osint/findings?investigation_id=${investigationId}` : "/osint/findings"),

  datasetStats: () => request<any>("/dataset/stats"),
  importDataset: (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return request<any>("/dataset/import", { method: "POST", body: fd });
  },
  queryDataset: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<{ total: number; records: import("../types").DatasetRecord[] }>(`/dataset/records?${qs.toString()}`);
  },
  runAutoLabel: (batch_limit: number, only_unlabeled: boolean) =>
    request<any>("/dataset/auto-label", { method: "POST", body: JSON.stringify({ batch_limit, only_unlabeled }) }),
  verifyDatasetRecord: (
    id: number,
    body: { verified_verdict: string; verified_family: string; verified_category: string; verified_by: string; notes: string },
  ) => request<any>(`/dataset/records/${id}/verify`, { method: "POST", body: JSON.stringify(body) }),
  getRecordHistory: (id: number) => request<any[]>(`/dataset/records/${id}/history`),

  hypervStatus: () => request<any>("/hyperv/status"),
  hypervScripts: () => request<{ scripts: { name: string; path: string; content: string }[] }>("/hyperv/scripts"),
  hypervJobs: () => request<import("../types").SandboxJob[]>("/hyperv/jobs"),
  createSandboxJob: (body: { investigation_id: number; file_sample_id?: number; vm_name?: string; snapshot_name?: string; notes?: string }) =>
    request<import("../types").SandboxJob>("/hyperv/jobs", { method: "POST", body: JSON.stringify(body) }),
  submitSandboxTelemetry: (jobId: number, body: { status: string; telemetry: Record<string, unknown>; notes: string }) =>
    request<import("../types").SandboxJob>(`/hyperv/jobs/${jobId}/telemetry`, { method: "POST", body: JSON.stringify(body) }),

  listReports: () => request<{ reports: { filename: string; size_bytes: number; created_at: number }[] }>("/reports/list"),
  generatePdf: (investigationId: number) =>
    request<{ filename: string; download_url: string; size_bytes: number }>(`/reports/${investigationId}/generate-pdf`, { method: "POST" }),

  getSettings: () => request<any>("/settings"),
  updateSettings: (body: Record<string, unknown>) => request<any>("/settings", { method: "PATCH", body: JSON.stringify(body) }),
  getYaraRules: () => request<{ rules: { filename: string; size_bytes: number; content: string }[] }>("/settings/yara-rules"),
};
