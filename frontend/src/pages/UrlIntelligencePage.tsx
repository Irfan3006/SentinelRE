import React, { useEffect, useState } from "react";
import { Globe, Link2, Loader2, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import { ProvenanceBadge, SeverityBadge } from "../components/Badges";

export function UrlIntelligencePage({
  activeInvestigationId,
  onCaseCreated,
}: {
  activeInvestigationId?: number;
  onCaseCreated: (id: number) => void;
}) {
  const [rawUrls, setRawUrls] = useState("https://example.com\nhttps://www.iana.org");
  const [title, setTitle] = useState("Bulk Infrastructure Triage");
  const [enumSubs, setEnumSubs] = useState(true);
  const [checkHttp, setCheckHttp] = useState(true);
  const [checkTls, setCheckTls] = useState(true);
  const [checkRdap, setCheckRdap] = useState(true);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [error, setError] = useState("");

  const refreshHistory = () => {
    api.listInfraRecords(activeInvestigationId).then((r) => setHistory(r.urls || [])).catch(() => {});
  };

  useEffect(() => {
    refreshHistory();
  }, [activeInvestigationId]);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    const urls = rawUrls.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (urls.length === 0) return;
    setLoading(true);
    setError("");
    try {
      const res = await api.bulkAnalyzeUrls({
        investigation_id: activeInvestigationId,
        investigation_title: title,
        urls,
        enumerate_subdomains: enumSubs,
        check_http_headers: checkHttp,
        check_tls: checkTls,
        check_rdap: checkRdap,
      });
      setResult(res);
      onCaseCreated(res.investigation_id);
      refreshHistory();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Bulk URL &amp; Interconnected Infrastructure Inspection</h1>
        <p className="text-xs text-slate-400">
          Simultaneously inspects DNS (A/AAAA/MX/NS/TXT/CNAME/SOA), RDAP/WHOIS, ASN ownership, TLS certificates, HTTP redirect chains, and cross-target shared infrastructure.
        </p>
      </div>

      <form onSubmit={handleAnalyze} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <label className="mb-1.5 block text-xs font-semibold text-slate-300">Target URLs / Domains (One per line, bulk mode)</label>
            <textarea
              rows={5}
              value={rawUrls}
              onChange={(e) => setRawUrls(e.target.value)}
              placeholder="https://example.com&#10;https://sub.example.org/login"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="space-y-3">
            {!activeInvestigationId && (
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-300">Investigation Title</label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                />
              </div>
            )}
            <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
              <label className="flex items-center gap-2"><input type="checkbox" checked={enumSubs} onChange={(e) => setEnumSubs(e.target.checked)} /> Subdomain Enumeration (crt.sh + DNS)</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={checkRdap} onChange={(e) => setCheckRdap(e.target.checked)} /> WHOIS / RDAP &amp; ASN Enrichment</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={checkTls} onChange={(e) => setCheckTls(e.target.checked)} /> SSL / TLS Certificate Inspection</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={checkHttp} onChange={(e) => setCheckHttp(e.target.checked)} /> HTTP Headers &amp; Redirect Chain</label>
            </div>
            <button
              type="submit"
              disabled={loading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Globe className="h-4 w-4" />}
              {loading ? "Inspecting Infrastructure..." : "Run Bulk Correlation Analysis"}
            </button>
          </div>
        </div>
        {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">{error}</div>}
      </form>

      {result?.correlations?.length > 0 && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
          <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-amber-300">
            <Link2 className="h-4 w-4" /> Cross-Target Infrastructure Correlations Detected
          </h2>
          <div className="space-y-1.5 text-xs">
            {result.correlations.map((c: any, idx: number) => (
              <div key={idx} className="rounded bg-slate-950/70 px-3 py-2 font-mono text-slate-200">
                <span className="text-amber-400">[{c.type.toUpperCase()}]</span> {c.indicator} ➔ shared across: {c.targets.join(", ")}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <ShieldAlert className="h-4 w-4 text-cyan-400" /> Analyzed URLs &amp; Redirect Telemetry
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Target URL</th>
                <th className="py-2 pr-4">HTTP</th>
                <th className="py-2 pr-4">Server</th>
                <th className="py-2 pr-4">Hops</th>
                <th className="py-2 pr-4">Risk</th>
                <th className="py-2 pr-4">Score</th>
                <th className="py-2">Provenance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {history.map((u) => (
                <tr key={u.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4 font-mono text-cyan-300">
                    <div>{u.normalized_url}</div>
                    {u.indicators?.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {u.indicators.map((ind: any, i: number) => (
                          <span key={i} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                            {ind.code}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 pr-4 font-mono">{u.http_status ?? "—"}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{u.server_header || "—"}</td>
                  <td className="py-2.5 pr-4 font-mono">{u.redirect_chain?.length || 0}</td>
                  <td className="py-2.5 pr-4"><SeverityBadge level={u.risk_level} /></td>
                  <td className="py-2.5 pr-4 font-mono">{u.reputation_score}</td>
                  <td className="py-2.5"><ProvenanceBadge status={u.data_status} /></td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-slate-500">No URL records in current view. Submit targets above.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
