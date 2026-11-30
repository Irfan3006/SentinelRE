import React, { useEffect, useState } from "react";
import { Download, FileText, Loader2 } from "lucide-react";
import { api } from "../api/client";
import type { Investigation } from "../types";

export function ReportsPage({
  activeInvestigationId,
  investigations,
}: {
  activeInvestigationId?: number;
  investigations: Investigation[];
}) {
  const [selectedId, setSelectedId] = useState<number>(activeInvestigationId ?? investigations[0]?.id ?? 0);
  const [reports, setReports] = useState<{ filename: string; size_bytes: number }[]>([]);
  const [generating, setGenerating] = useState(false);
  const [generated, setGenerated] = useState<any>(null);

  const loadReports = () => {
    api.listReports().then((r) => setReports(r.reports)).catch(() => {});
  };

  useEffect(() => {
    if (activeInvestigationId) setSelectedId(activeInvestigationId);
    else if (investigations[0]?.id && !selectedId) setSelectedId(investigations[0].id);
    loadReports();
  }, [activeInvestigationId, investigations]);

  const handleGenerate = async () => {
    if (!selectedId) return;
    setGenerating(true);
    try {
      const res = await api.generatePdf(selectedId);
      setGenerated(res);
      loadReports();
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white flex items-center gap-2">
          <FileText className="h-5 w-5 text-cyan-400" /> Professional Investigation Reports (13-Section PDF, JSON, CSV)
        </h1>
        <p className="text-xs text-slate-400">
          Generates complete executive &amp; technical cybersecurity PDF reports via ReportLab including relationship topology previews, severity charts, IOC lists, and remediation guidance.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <select value={selectedId} onChange={(e) => setSelectedId(Number(e.target.value))} className="min-w-[300px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-2">
            {investigations.map((i) => (
              <option key={i.id} value={i.id}>[{i.case_code}] {i.title} ({i.severity.toUpperCase()})</option>
            ))}
          </select>

          <button
            onClick={handleGenerate}
            disabled={!selectedId || generating}
            className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-40"
          >
            {generating ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileText className="h-4 w-4" />}
            Generate 13-Section PDF Report
          </button>

          {selectedId > 0 && (
            <>
              <a href={`/api/reports/${selectedId}/export-json`} className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 hover:bg-slate-800">
                <Download className="h-3.5 w-3.5" /> Export Findings JSON
              </a>
              <a href={`/api/reports/${selectedId}/export-csv`} className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 hover:bg-slate-800">
                <Download className="h-3.5 w-3.5" /> Export Findings CSV
              </a>
            </>
          )}
        </div>

        {generated && (
          <div className="flex items-center justify-between rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-emerald-300">
            <span>Generated <strong>{generated.filename}</strong> ({Math.round(generated.size_bytes / 1024)} KB)</span>
            <a href={generated.download_url} className="rounded bg-emerald-600 px-3 py-1 font-semibold text-white hover:bg-emerald-500">
              Download PDF
            </a>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Generated PDF Report Archive ({reports.length})</h2>
        <div className="space-y-2 text-xs">
          {reports.map((r) => (
            <div key={r.filename} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5">
              <span className="font-mono text-cyan-300">{r.filename}</span>
              <div className="flex items-center gap-4">
                <span className="text-slate-400">{Math.round(r.size_bytes / 1024)} KB</span>
                <a href={`/api/reports/download/${r.filename}`} className="flex items-center gap-1 text-emerald-400 hover:underline">
                  <Download className="h-3.5 w-3.5" /> Download
                </a>
              </div>
            </div>
          ))}
          {reports.length === 0 && <div className="py-6 text-center text-slate-500">No PDF reports generated yet.</div>}
        </div>
      </div>
    </div>
  );
}
