import React from "react";

const SEV_STYLES: Record<string, string> = {
  critical: "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/40",
  high: "bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40",
  low: "bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/40",
  informational: "bg-slate-200 dark:bg-slate-700/40 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-600/50",
  malicious: "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/40",
  suspicious: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40",
  benign: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/40",
  unknown: "bg-slate-200 dark:bg-slate-700/40 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-600/50",
  verified: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/40",
  auto_suggested: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/40",
  unlabeled: "bg-slate-200 dark:bg-slate-700/40 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-600/50",
};

export function SeverityBadge({ level }: { level?: string }) {
  const key = (level || "informational").toLowerCase();
  const cls = SEV_STYLES[key] || SEV_STYLES.informational;
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${cls}`}>
      {key}
    </span>
  );
}

export function ProvenanceBadge({ status }: { status?: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    real_observed: { label: "REAL OBSERVED", cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30" },
    generated_query: { label: "GENERATED DORK", cls: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30" },
    unavailable: { label: "UNAVAILABLE", cls: "bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-300 dark:border-slate-700" },
    blocked_ssrf: { label: "SSRF BLOCKED", cls: "bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30" },
    blueprint_manifest: { label: "LAB BLUEPRINT", cls: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30" },
  };
  const info = map[status || "real_observed"] || { label: (status || "UNKNOWN").toUpperCase(), cls: "bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700" };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function MetricCard({
  label,
  value,
  sub,
  icon,
  accent = "text-cyan-600 dark:text-cyan-400",
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: React.ReactNode;
  accent?: string;
}) {
  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-slate-900/70 p-4 shadow-sm backdrop-blur transition-colors">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">{label}</span>
        <span className={accent}>{icon}</span>
      </div>
      <div className="mt-2 text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}
