import React, { useEffect, useState } from "react";
import { Binary, HardDrive, Loader2, Upload } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { SeverityBadge } from "../components/Badges";

export function FileAnalyzerPage({
  activeInvestigationId,
  onCaseCreated,
}: {
  activeInvestigationId?: number;
  onCaseCreated: (id: number) => void;
}) {
  const [samples, setSamples] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const navigate = useNavigate();

  const loadSamples = () => {
    api.listSamples(activeInvestigationId).then((rows) => {
      setSamples(rows);
      if (rows.length && !selected) setSelected(rows[0]);
    }).catch(() => {});
  };

  useEffect(() => {
    loadSamples();
  }, [activeInvestigationId]);

  const handleUpload = async (file: File) => {
    setLoading(true);
    setError("");
    setMsg("");
    try {
      const res = await api.uploadArtifact(file, activeInvestigationId, `Binary/File Analysis: ${file.name}`);
      onCaseCreated(res.static_analysis.investigation_id);
      const rows = await api.listSamples(res.static_analysis.investigation_id);
      setSamples(rows);
      if (rows.length) setSelected(rows[0]);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleSendToHyperV = async () => {
    if (!selected) return;
    const job = await api.createSandboxJob({
      investigation_id: selected.investigation_id,
      file_sample_id: selected.id,
      notes: `Queued from File Analyzer for ${selected.filename}`,
    });
    setMsg(`Sandbox Job #${job.id} queued (${job.job_mode}). View in Hyper-V Lab.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Binary className="h-5 w-5 text-cyan-400" /> Static Binary &amp; Document Analyzer
          </h1>
          <p className="text-xs text-slate-400">
            Quarantines uploaded executables, PDFs, Office files, and scripts safely; runs SHA-256/SHA-1/MD5, entropy, PE/LIEF imports, PyMuPDF checks, YARA-X, and string IOC extraction.
          </p>
        </div>

        <label className="flex cursor-pointer items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500">
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
          Upload Executable / Document
          <input type="file" className="hidden" onChange={(e) => e.target.files?.[0] && handleUpload(e.target.files[0])} />
        </label>
      </div>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">{error}</div>}
      {msg && (
        <div className="flex items-center justify-between rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
          <span>{msg}</span>
          <button onClick={() => navigate("/hyperv")} className="underline">Open Hyper-V Lab</button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Quarantined Samples ({samples.length})</h2>
          <div className="space-y-2 max-h-[560px] overflow-y-auto">
            {samples.map((s) => (
              <button
                key={s.id}
                onClick={() => setSelected(s)}
                className={`w-full rounded-lg border p-3 text-left text-xs transition ${
                  selected?.id === s.id ? "border-cyan-500 bg-cyan-500/10" : "border-slate-800 bg-slate-950/60 hover:bg-slate-800/50"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-semibold text-slate-100">{s.filename}</span>
                  <SeverityBadge level={s.severity} />
                </div>
                <div className="mt-1 font-mono text-[10px] text-slate-400">{s.detected_type} • {s.file_size} B • Ent {s.entropy}</div>
                <div className="mt-1 truncate font-mono text-[10px] text-cyan-400">{s.sha256}</div>
              </button>
            ))}
            {samples.length === 0 && <p className="py-6 text-center text-xs text-slate-500">No files quarantined yet.</p>}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          {selected ? (
            <div className="space-y-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <h2 className="text-base font-bold text-white">{selected.filename}</h2>
                  <div className="mt-0.5 text-slate-400">{selected.detected_type} ({selected.mime_type})</div>
                </div>
                <div className="flex items-center gap-2">
                  <SeverityBadge level={selected.severity} />
                  <button
                    onClick={handleSendToHyperV}
                    className="flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-semibold text-amber-300 hover:bg-amber-500/20"
                  >
                    <HardDrive className="h-3.5 w-3.5" /> Queue Hyper-V Sandbox
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2 rounded-lg bg-slate-950/70 p-3 font-mono text-[11px]">
                <div><span className="text-slate-500">SHA-256:</span> <span className="text-cyan-300">{selected.sha256}</span></div>
                <div><span className="text-slate-500">SHA-1:  </span> {selected.sha1}</div>
                <div><span className="text-slate-500">MD5:    </span> {selected.md5}</div>
                <div><span className="text-slate-500">Entropy:</span> {selected.entropy} / 8.0 | <span className="text-slate-500">Risk Score:</span> {selected.risk_score}/100</div>
              </div>

              <div>
                <h3 className="mb-1.5 font-semibold text-slate-300">YARA Rule Matches ({selected.yara_matches?.length || 0})</h3>
                {selected.yara_matches?.length ? (
                  <div className="flex flex-wrap gap-2">
                    {selected.yara_matches.map((m: any, idx: number) => (
                      <div key={idx} className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-1.5">
                        <div className="font-mono font-bold text-red-300">{m.rule}</div>
                        <div className="text-[11px] text-slate-300">{m.description}</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-slate-500">No YARA matches triggered.</div>
                )}
              </div>

              {selected.pe_info?.is_pe && (
                <div>
                  <h3 className="mb-1.5 font-semibold text-slate-300">PE Binary Analysis (pefile + LIEF)</h3>
                  <div className="rounded-lg bg-slate-950 p-3 font-mono text-[11px] space-y-2">
                    <div>Imphash: {selected.pe_info.imphash} | Entry: {selected.pe_info.entry_point} | NX: {String(selected.pe_info.has_nx)} | Signed: {String(selected.pe_info.has_signature)}</div>
                    <div className="text-amber-300">Suspicious Imports: {(selected.pe_info.suspicious_apis || []).map((a: any) => a.api).join(", ") || "None"}</div>
                  </div>
                </div>
              )}

              {selected.doc_info?.is_document && (
                <div>
                  <h3 className="mb-1.5 font-semibold text-slate-300">Document Analysis ({selected.doc_info.doc_type})</h3>
                  <pre className="rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300 overflow-x-auto">
                    {JSON.stringify(selected.doc_info, null, 2)}
                  </pre>
                </div>
              )}

              <div>
                <h3 className="mb-1.5 font-semibold text-slate-300">Extracted String IOCs &amp; Highlighted Strings</h3>
                <pre className="max-h-48 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                  {JSON.stringify({ iocs: selected.extracted_iocs, highlighted: selected.strings_summary?.highlighted_strings }, null, 2)}
                </pre>
              </div>
            </div>
          ) : (
            <div className="py-20 text-center text-xs text-slate-500">Select or upload a file sample to view static telemetry.</div>
          )}
        </div>
      </div>
    </div>
  );
}
