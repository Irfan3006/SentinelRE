import React, { useEffect, useState } from "react";
import { CheckCircle2, Play, Tags } from "lucide-react";
import { api } from "../api/client";
import type { DatasetRecord } from "../types";
import { SeverityBadge } from "../components/Badges";

export function AutomatedLabelingPage() {
  const [records, setRecords] = useState<DatasetRecord[]>([]);
  const [selected, setSelected] = useState<DatasetRecord | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [verdict, setVerdict] = useState("malicious");
  const [family, setFamily] = useState("");
  const [category, setCategory] = useState("");
  const [analyst, setAnalyst] = useState("senior-analyst");
  const [notes, setNotes] = useState("");
  const [batchStatus, setBatchStatus] = useState("");

  const loadQueue = async () => {
    const res = await api.queryDataset({ limit: 50, offset: 0 });
    setRecords(res.records);
    if (res.records.length && !selected) {
      selectRecord(res.records[0]);
    }
  };

  const selectRecord = async (rec: DatasetRecord) => {
    setSelected(rec);
    setVerdict(rec.verified_verdict || (rec.auto_verdict !== "unknown" ? rec.auto_verdict : "suspicious"));
    setFamily(rec.verified_family || rec.auto_family || "");
    setCategory(rec.verified_category || rec.auto_category || "");
    const h = await api.getRecordHistory(rec.id);
    setHistory(h);
  };

  useEffect(() => {
    loadQueue().catch(() => {});
  }, []);

  const handleRunBatch = async () => {
    const res = await api.runAutoLabel(5000, false);
    setBatchStatus(`Auto-labeled ${res.processed_records} records (Malicious: ${res.verdict_breakdown.malicious}, Suspicious: ${res.verdict_breakdown.suspicious}, Benign: ${res.verdict_breakdown.benign}).`);
    await loadQueue();
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    await api.verifyDatasetRecord(selected.id, {
      verified_verdict: verdict,
      verified_family: family,
      verified_category: category,
      verified_by: analyst,
      notes,
    });
    setBatchStatus(`Record #${selected.id} verified as ${verdict.toUpperCase()} (${family || "unattributed"}).`);
    setNotes("");
    await loadQueue();
    const h = await api.getRecordHistory(selected.id);
    setHistory(h);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Tags className="h-5 w-5 text-cyan-400" /> Automated Labeling &amp; Analyst Verification
          </h1>
          <p className="text-xs text-slate-400">
            Run rule-based classification suggestions in batches and verify ground-truth labels with an immutable audit history.
          </p>
        </div>
        <button onClick={handleRunBatch} className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500">
          <Play className="h-4 w-4" /> Run Batch Auto-Labeler (Up to 5,000)
        </button>
      </div>

      {batchStatus && <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 p-3 text-xs text-cyan-200">{batchStatus}</div>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2 max-h-[640px] overflow-y-auto">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Review Queue ({records.length})</h2>
          {records.map((r) => (
            <button
              key={r.id}
              onClick={() => selectRecord(r)}
              className={`w-full rounded-lg border p-2.5 text-left text-xs ${
                selected?.id === r.id ? "border-cyan-500 bg-cyan-500/10" : "border-slate-800 bg-slate-950/60 hover:bg-slate-800/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-semibold text-slate-200">{r.sample_name}</span>
                <SeverityBadge level={r.label_status} />
              </div>
              <div className="mt-1 flex items-center justify-between text-[11px] text-slate-400">
                <span>Auto: {r.auto_verdict} ({Math.round(r.auto_confidence * 100)}%)</span>
                <span>{r.auto_family || "—"}</span>
              </div>
            </button>
          ))}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2 space-y-5">
          {selected ? (
            <>
              <div className="border-b border-slate-800 pb-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-base font-bold text-white">{selected.sample_name}</h2>
                  <SeverityBadge level={selected.label_status} />
                </div>
                <div className="mt-1 font-mono text-[11px] text-cyan-400">{selected.sha256}</div>
                <div className="mt-2 rounded bg-slate-950 p-2.5 text-xs text-slate-300">
                  <strong>Auto Suggestion:</strong> {selected.auto_verdict.toUpperCase()} | Family: {selected.auto_family || "None"} | Confidence: {Math.round(selected.auto_confidence * 100)}%
                  <div className="mt-1 text-[11px] text-slate-400">Rationale: {selected.auto_rationale || "No automated rationale yet."}</div>
                </div>
              </div>

              <form onSubmit={handleVerify} className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                <div>
                  <label className="mb-1 block text-slate-400">Verified Verdict (Ground Truth)</label>
                  <select value={verdict} onChange={(e) => setVerdict(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2">
                    <option value="malicious">Malicious</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="benign">Benign</option>
                    <option value="unknown">Unknown</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-400">Malware Family</label>
                  <input value={family} onChange={(e) => setFamily(e.target.value)} placeholder="e.g. Emotet, AgentTesla, Clean" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2" />
                </div>
                <div>
                  <label className="mb-1 block text-slate-400">Malware Category</label>
                  <input value={category} onChange={(e) => setCategory(e.target.value)} placeholder="e.g. infostealer, ransomware" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2" />
                </div>
                <div>
                  <label className="mb-1 block text-slate-400">Verified By</label>
                  <input value={analyst} onChange={(e) => setAnalyst(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2" />
                </div>
                <div className="md:col-span-2">
                  <label className="mb-1 block text-slate-400">Verification Notes</label>
                  <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Evidence rationale for audit trail..." className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2" />
                </div>
                <div className="md:col-span-2">
                  <button type="submit" className="flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 font-semibold text-white hover:bg-emerald-500">
                    <CheckCircle2 className="h-4 w-4" /> Commit Analyst Ground Truth Label
                  </button>
                </div>
              </form>

              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Label History &amp; Audit Trail</h3>
                <div className="space-y-1.5 max-h-44 overflow-y-auto text-xs">
                  {history.map((h) => (
                    <div key={h.id} className="rounded border border-slate-800 bg-slate-950/70 px-3 py-2">
                      <span className="font-mono text-cyan-300">[{h.change_type}]</span> by <strong>{h.actor}</strong>: {h.previous_verdict || "none"} ➔ <strong>{h.new_verdict}</strong> ({h.new_family || "—"}) — <span className="text-slate-400">{h.notes}</span>
                    </div>
                  ))}
                  {history.length === 0 && <div className="text-slate-500">No label changes logged yet.</div>}
                </div>
              </div>
            </>
          ) : (
            <div className="py-20 text-center text-xs text-slate-500">Import dataset records first to begin automated labeling &amp; verification.</div>
          )}
        </div>
      </div>
    </div>
  );
}
