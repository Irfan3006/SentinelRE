import React, { useEffect, useState } from "react";
import { History, Plus, Save, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { Investigation } from "../types";
import { SeverityBadge } from "../components/Badges";

export function InvestigationHistoryPage({
  investigations,
  refreshInvestigations,
  onSelectInvestigation,
}: {
  investigations: Investigation[];
  refreshInvestigations: () => Promise<void>;
  onSelectInvestigation: (id: number) => void;
}) {
  const [selectedId, setSelectedId] = useState<number | null>(investigations[0]?.id ?? null);
  const [detail, setDetail] = useState<any>(null);
  const [notes, setNotes] = useState("");
  const [newTitle, setNewTitle] = useState("");

  const loadDetail = async (id: number) => {
    setSelectedId(id);
    onSelectInvestigation(id);
    const d = await api.getInvestigation(id);
    setDetail(d);
    setNotes(d.investigation.analyst_notes || "");
  };

  useEffect(() => {
    if (selectedId) loadDetail(selectedId).catch(() => {});
  }, [selectedId]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const inv = await api.createInvestigation({ title: newTitle.trim() });
    setNewTitle("");
    await refreshInvestigations();
    await loadDetail(inv.id);
  };

  const handleSaveNotes = async () => {
    if (!selectedId) return;
    await api.updateInvestigation(selectedId, { analyst_notes: notes });
    await refreshInvestigations();
    await loadDetail(selectedId);
  };

  const handleDelete = async (id: number) => {
    await api.deleteInvestigation(id);
    setDetail(null);
    setSelectedId(null);
    await refreshInvestigations();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <History className="h-5 w-5 text-cyan-400" /> Investigation History &amp; Case Management
          </h1>
          <p className="text-xs text-slate-400">Audit logs, IOCs, findings, and persistent analyst notes per investigation.</p>
        </div>
        <form onSubmit={handleCreate} className="flex gap-2 text-xs">
          <input value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="New investigation title..." className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5" />
          <button type="submit" className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500">
            <Plus className="h-3.5 w-3.5" /> Create Case
          </button>
        </form>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2 max-h-[620px] overflow-y-auto">
          {investigations.map((inv) => (
            <div
              key={inv.id}
              onClick={() => loadDetail(inv.id)}
              className={`cursor-pointer rounded-lg border p-3 text-xs ${
                selectedId === inv.id ? "border-cyan-500 bg-cyan-500/10" : "border-slate-800 bg-slate-950/60 hover:bg-slate-800/40"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-bold text-cyan-300">{inv.case_code}</span>
                <SeverityBadge level={inv.severity} />
              </div>
              <div className="mt-1 font-medium text-slate-100">{inv.title}</div>
              <div className="mt-1 text-[11px] text-slate-400">Risk {inv.risk_score}/100 • {inv.created_at.slice(0, 10)}</div>
            </div>
          ))}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2 space-y-4 text-xs">
          {detail ? (
            <>
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div>
                  <div className="font-mono text-cyan-300">{detail.investigation.case_code}</div>
                  <h2 className="text-base font-bold text-white">{detail.investigation.title}</h2>
                </div>
                <button onClick={() => handleDelete(detail.investigation.id)} className="flex items-center gap-1 rounded border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-red-300 hover:bg-red-500/20">
                  <Trash2 className="h-3.5 w-3.5" /> Delete
                </button>
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-300">Analyst Notes (Included in PDF Report)</label>
                <div className="flex gap-2">
                  <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} className="flex-1 rounded-lg border border-slate-700 bg-slate-950 p-2.5" />
                  <button onClick={handleSaveNotes} className="flex items-center gap-1 self-end rounded-lg bg-emerald-600 px-3 py-2 font-semibold text-white hover:bg-emerald-500">
                    <Save className="h-3.5 w-3.5" /> Save
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 font-mono">
                <div className="rounded bg-slate-950 p-2.5">Findings: {detail.findings.length}</div>
                <div className="rounded bg-slate-950 p-2.5">IOCs: {detail.iocs.length}</div>
                <div className="rounded bg-slate-950 p-2.5">URLs: {detail.urls.length}</div>
                <div className="rounded bg-slate-950 p-2.5">Files: {detail.file_samples.length}</div>
              </div>

              <div>
                <h3 className="mb-1.5 font-semibold text-slate-300">Investigation Audit Log</h3>
                <div className="max-h-56 overflow-y-auto space-y-1">
                  {detail.audit_logs.map((a: any) => (
                    <div key={a.id} className="rounded bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-300">
                      [{a.created_at.slice(0, 19)}] <span className="text-cyan-400">{a.action}</span> — {JSON.stringify(a.details)}
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <div className="py-20 text-center text-slate-500">Select an investigation case to view history and notes.</div>
          )}
        </div>
      </div>
    </div>
  );
}
