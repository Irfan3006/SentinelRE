import React, { useEffect, useState } from "react";
import { Code2, Globe, Loader2, Upload } from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/Badges";

export function SourceCodeScannerPage({
  activeInvestigationId,
  onCaseCreated,
}: {
  activeInvestigationId?: number;
  onCaseCreated: (id: number) => void;
}) {
  const [dragging, setDragging] = useState(false);
  const [repoUrl, setRepoUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [scanResult, setScanResult] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [sevFilter, setSevFilter] = useState("");
  const [error, setError] = useState("");

  const refreshFindings = () => {
    api.listSourceFindings(activeInvestigationId, sevFilter || undefined).then(setFindings).catch(() => {});
  };

  useEffect(() => {
    refreshFindings();
  }, [activeInvestigationId, sevFilter]);

  const handleFileUpload = async (file: File) => {
    setLoading(true);
    setError("");
    try {
      const res = await api.uploadArtifact(file, activeInvestigationId, `Source Audit: ${file.name}`);
      setScanResult(res);
      onCaseCreated(res.static_analysis.investigation_id);
      refreshFindings();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleRepoFetch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoUrl.trim()) return;
    setLoading(true);
    setError("");
    try {
      const res = await api.fetchRemoteSource({
        investigation_id: activeInvestigationId,
        repo_or_file_url: repoUrl.trim(),
      });
      setScanResult(res);
      onCaseCreated(res.static_analysis.investigation_id);
      refreshFindings();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white flex items-center gap-2">
          <Code2 className="h-5 w-5 text-cyan-400" /> Deep Source Code &amp; Archive Scanner
        </h1>
        <p className="text-xs text-slate-400">
          Static AST &amp; signature auditing for Python, JS/TS, PHP, PowerShell, Bash, C/C++, and ZIP archives with Zip-Slip protection. Never executes uploaded code.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            const f = e.dataTransfer.files?.[0];
            if (f) handleFileUpload(f);
          }}
          className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 text-center transition ${
            dragging ? "border-cyan-400 bg-cyan-500/10" : "border-slate-700 bg-slate-900/60"
          }`}
        >
          <Upload className="mb-2 h-7 w-7 text-cyan-400" />
          <p className="text-xs font-semibold text-slate-200">Drag &amp; drop Source File or ZIP Archive</p>
          <p className="mt-1 text-[11px] text-slate-500">Supports .py, .js, .php, .ps1, .sh, .c, .cpp, .zip</p>
          <label className="mt-3 cursor-pointer rounded-lg bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500">
            Select File / ZIP
            <input type="file" className="hidden" onChange={(e) => e.target.files?.[0] && handleFileUpload(e.target.files[0])} />
          </label>
        </div>

        <form onSubmit={handleRepoFetch} className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div>
            <label className="mb-1.5 flex items-center gap-2 text-xs font-semibold text-slate-200">
              <Globe className="h-4 w-4 text-cyan-400" /> Public GitHub Repository or Raw File URL
            </label>
            <input
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/owner/repo or https://raw.githubusercontent.com/..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            />
            <p className="mt-2 text-[11px] text-slate-500">Downloads archive into isolated quarantine memory with SSRF &amp; size limits before static inspection.</p>
          </div>
          <button
            type="submit"
            disabled={loading}
            className="mt-4 flex items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Fetch &amp; Audit Statically
          </button>
        </form>
      </div>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">{error}</div>}

      {scanResult && (
        <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-4 text-xs">
          <div className="font-semibold text-cyan-300">
            Last Scan Completed: {scanResult.static_analysis.filename} — Audited {scanResult.audited_files_count} source file(s), {scanResult.source_findings_count} finding(s), Risk {scanResult.static_analysis.risk_score}/100 ({scanResult.static_analysis.severity.toUpperCase()})
          </div>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Source Code Security &amp; Malware Findings ({findings.length})</h2>
          <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </div>

        <div className="space-y-2 max-h-[500px] overflow-y-auto">
          {findings.map((f) => (
            <div key={f.id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <SeverityBadge level={f.severity} />
                  <span className="font-mono font-semibold text-cyan-300">{f.rule_id}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-300">{f.language}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-400">{f.file_path}:{f.line_number}</span>
              </div>
              <div className="text-slate-200">{f.description}</div>
              {f.snippet && <pre className="overflow-x-auto rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-amber-200">{f.snippet}</pre>}
              <div className="text-[11px] text-emerald-400/90">Remediation: {f.remediation}</div>
            </div>
          ))}
          {findings.length === 0 && <p className="py-6 text-center text-xs text-slate-500">No source findings recorded yet.</p>}
        </div>
      </div>
    </div>
  );
}
