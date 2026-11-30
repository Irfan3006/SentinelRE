import React, { useEffect, useState } from "react";
import { Loader2, Radar } from "lucide-react";
import { api } from "../api/client";
import { ProvenanceBadge } from "../components/Badges";

export function OsintIntelligencePage({
  activeInvestigationId,
  onCaseCreated,
}: {
  activeInvestigationId?: number;
  onCaseCreated: (id: number) => void;
}) {
  const [target, setTarget] = useState("example.com");
  const [targetType, setTargetType] = useState("auto");
  const [includeCrtsh, setIncludeCrtsh] = useState(true);
  const [includeGithub, setIncludeGithub] = useState(true);
  const [includeFeeds, setIncludeFeeds] = useState(true);
  const [includeRdap, setIncludeRdap] = useState(true);
  const [loading, setLoading] = useState(false);
  const [lastRun, setLastRun] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [error, setError] = useState("");

  const refresh = () => {
    api.listOsintFindings(activeInvestigationId).then(setFindings).catch(() => {});
  };

  useEffect(() => {
    refresh();
  }, [activeInvestigationId]);

  const handleCollect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    setLoading(true);
    setError("");
    try {
      const res = await api.collectOsint({
        investigation_id: activeInvestigationId,
        target: target.trim(),
        target_type: targetType,
        include_crtsh: includeCrtsh,
        include_github: includeGithub,
        include_public_feeds: includeFeeds,
        include_rdap: includeRdap,
      });
      setLastRun(res);
      onCaseCreated(res.investigation_id);
      refresh();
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
          <Radar className="h-5 w-5 text-cyan-400" /> Multi-Source OSINT Intelligence
        </h1>
        <p className="text-xs text-slate-400">
          Aggregates Certificate Transparency logs, Public DNS/RDAP, Public GitHub Intelligence, open community threat feeds (URLhaus/Feodo/OpenPhish), and Search Dork synthesis without paid APIs or auth bypass.
        </p>
      </div>

      <form onSubmit={handleCollect} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4 text-xs">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Domain, IP, URL, SHA-256, or keyword..."
            className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100"
          />
          <select value={targetType} onChange={(e) => setTargetType(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2">
            <option value="auto">Auto-detect Target Type</option>
            <option value="domain">Domain</option>
            <option value="ip">IP Address</option>
            <option value="sha256">SHA-256 Hash</option>
            <option value="url">URL</option>
            <option value="keyword">Keyword / Campaign</option>
          </select>
          <button
            type="submit"
            disabled={loading}
            className="flex items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}
            Collect OSINT
          </button>
        </div>

        <div className="flex flex-wrap gap-5 text-slate-300">
          <label className="flex items-center gap-2"><input type="checkbox" checked={includeCrtsh} onChange={(e) => setIncludeCrtsh(e.target.checked)} /> crt.sh CT Logs</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={includeRdap} onChange={(e) => setIncludeRdap(e.target.checked)} /> Public RDAP/DNS</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={includeGithub} onChange={(e) => setIncludeGithub(e.target.checked)} /> Public GitHub API</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={includeFeeds} onChange={(e) => setIncludeFeeds(e.target.checked)} /> Public Threat Feeds (URLhaus / Feodo / OpenPhish)</label>
        </div>
        {error && <div className="rounded border border-red-500/40 bg-red-500/10 p-2 text-red-300">{error}</div>}
      </form>

      {lastRun?.source_statuses && (
        <div className="grid grid-cols-1 gap-2 md:grid-cols-3 text-xs">
          {lastRun.source_statuses.map((s: any, i: number) => (
            <div key={i} className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">{s.source}</span>
                <ProvenanceBadge status={s.status} />
              </div>
              <div className="mt-1 text-[11px] text-slate-400">{s.detail || "Completed"}</div>
            </div>
          ))}
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2">
        <h2 className="text-sm font-semibold text-slate-200">Collected OSINT Evidence Ledger ({findings.length})</h2>
        <div className="space-y-2 max-h-[480px] overflow-y-auto text-xs">
          {findings.map((f) => (
            <div key={f.id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ProvenanceBadge status={f.data_status} />
                  <span className="font-semibold text-cyan-300">{f.source_name}</span>
                  <span className="text-slate-100">{f.title}</span>
                </div>
                <span className="font-mono text-[11px] text-emerald-400">Confidence: {Math.round(f.confidence * 100)}%</span>
              </div>
              <div className="text-slate-300">{f.summary}</div>
              {f.dork_query && <div className="font-mono text-[11px] text-indigo-300">Query: {f.dork_query}</div>}
              {f.source_url && (
                <a href={f.source_url} target="_blank" rel="noreferrer" className="block truncate font-mono text-[11px] text-sky-400 hover:underline">
                  {f.source_url}
                </a>
              )}
            </div>
          ))}
          {findings.length === 0 && <div className="py-8 text-center text-xs text-slate-500">No OSINT intelligence collected yet.</div>}
        </div>
      </div>
    </div>
  );
}
