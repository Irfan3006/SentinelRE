import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Database,
  FileCode2,
  FolderSearch,
  Globe,
  HardDrive,
  Radar,
  ShieldAlert,
  Tags,
} from "lucide-react";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import { useTheme } from "../context/ThemeContext";
import type { DashboardOverview } from "../types";
import { MetricCard, SeverityBadge } from "../components/Badges";

const SEV_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  informational: "#64748b",
};

export function DashboardPage({ onSelectInvestigation }: { onSelectInvestigation: (id: number) => void }) {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [error, setError] = useState("");
  const navigate = useNavigate();
  const { theme } = useTheme();
  const isDark = theme === "dark";

  useEffect(() => {
    api.dashboardOverview().then(setData).catch((e) => setError(e.message));
  }, []);

  if (error) return <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">{error}</div>;
  if (!data) return <div className="text-sm text-slate-400">Loading SOC telemetry...</div>;

  const m = data.metrics;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Threat &amp; Malware Research Overview</h1>
          <p className="text-xs text-slate-400">Localhost multi-engine SOC telemetry across infrastructure, static analysis, OSINT, datasets, and Hyper-V lab.</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => navigate("/urls")} className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500">
            Bulk URL Inspection
          </button>
          <button onClick={() => navigate("/source-scanner")} className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-800">
            Scan Code / Sample
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard label="Total Investigations" value={m.total_investigations} icon={<FolderSearch className="h-4 w-4" />} />
        <MetricCard label="URLs Analyzed" value={m.urls_analyzed} icon={<Globe className="h-4 w-4" />} accent="text-sky-400" />
        <MetricCard label="Files Analyzed" value={m.files_analyzed} icon={<FileCode2 className="h-4 w-4" />} accent="text-indigo-400" />
        <MetricCard label="Unique IOCs" value={m.unique_iocs} icon={<Activity className="h-4 w-4" />} accent="text-emerald-400" />
        <MetricCard label="Malware Samples" value={m.malware_samples} icon={<ShieldAlert className="h-4 w-4" />} accent="text-orange-400" />
        <MetricCard label="Dataset Records" value={m.dataset_records.toLocaleString()} sub="Pipeline capacity: 1,000,000" icon={<Database className="h-4 w-4" />} accent="text-cyan-400" />
        <MetricCard label="Pending Labeling Tasks" value={m.pending_labeling_tasks} icon={<Tags className="h-4 w-4" />} accent="text-amber-400" />
        <MetricCard label="Critical Findings" value={m.critical_findings} icon={<AlertTriangle className="h-4 w-4" />} accent="text-red-400" />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-2">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Findings Severity Distribution</h2>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.severity_distribution}>
                <XAxis dataKey="severity" stroke={isDark ? "#94a3b8" : "#475569"} fontSize={11} />
                <YAxis stroke={isDark ? "#94a3b8" : "#475569"} fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: isDark ? "#0f172a" : "#ffffff",
                    border: isDark ? "1px solid #334155" : "1px solid #cbd5e1",
                    color: isDark ? "#f1f5f9" : "#0f172a",
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {data.severity_distribution.map((entry) => (
                    <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || "#38bdf8"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Threat Intelligence Overview</h2>
          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-2">
              <span className="flex items-center gap-2 text-slate-400"><Radar className="h-3.5 w-3.5 text-cyan-400" /> Real OSINT Findings</span>
              <span className="font-mono font-bold text-slate-100">{data.threat_intel_overview.osint_observed_findings}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-2">
              <span className="flex items-center gap-2 text-slate-400"><HardDrive className="h-3.5 w-3.5 text-amber-400" /> Hyper-V Sandbox Jobs</span>
              <span className="font-mono font-bold text-slate-100">{data.threat_intel_overview.sandbox_jobs_total}</span>
            </div>
          </div>

          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Top Dataset Malware Families</h3>
            {data.threat_intel_overview.top_malware_families.length === 0 ? (
              <p className="text-xs text-slate-500">No dataset families ingested yet.</p>
            ) : (
              <div className="space-y-1.5">
                {data.threat_intel_overview.top_malware_families.map((f) => (
                  <div key={f.family} className="flex items-center justify-between text-xs">
                    <span className="text-slate-300">{f.family}</span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">{f.count}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Recent Investigations</h2>
          <button onClick={() => navigate("/investigations")} className="text-xs text-cyan-400 hover:underline">
            View All Cases
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Case Code</th>
                <th className="py-2 pr-4">Title</th>
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4">Risk Score</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {data.recent_investigations.map((inv) => (
                <tr key={inv.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4 font-mono text-cyan-300">{inv.case_code}</td>
                  <td className="py-2.5 pr-4 font-medium text-slate-200">{inv.title}</td>
                  <td className="py-2.5 pr-4"><SeverityBadge level={inv.severity} /></td>
                  <td className="py-2.5 pr-4 font-mono">{inv.risk_score}/100</td>
                  <td className="py-2.5 pr-4 uppercase text-slate-400">{inv.status}</td>
                  <td className="py-2.5 flex gap-2">
                    <button
                      onClick={() => {
                        onSelectInvestigation(inv.id);
                        navigate("/graph");
                      }}
                      className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 text-[11px] text-cyan-300 hover:bg-cyan-500/20"
                    >
                      Open Graph
                    </button>
                    <button
                      onClick={() => {
                        onSelectInvestigation(inv.id);
                        navigate("/reports");
                      }}
                      className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
                    >
                      Report
                    </button>
                  </td>
                </tr>
              ))}
              {data.recent_investigations.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500">
                    No investigations recorded yet. Run a Bulk URL Inspection, File Upload, or OSINT search to create one.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
