import React, { useEffect, useState } from "react";
import { HardDrive, Play, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import type { Investigation, SandboxJob } from "../types";
import { ProvenanceBadge, SeverityBadge } from "../components/Badges";

export function HyperVLabPage({
  activeInvestigationId,
  investigations,
}: {
  activeInvestigationId?: number;
  investigations: Investigation[];
}) {
  const [status, setStatus] = useState<any>(null);
  const [jobs, setJobs] = useState<SandboxJob[]>([]);
  const [scripts, setScripts] = useState<{ name: string; path: string; content: string }[]>([]);
  const [invId, setInvId] = useState<number>(activeInvestigationId ?? investigations[0]?.id ?? 0);
  const [notes, setNotes] = useState("Isolated dynamic behavior triage with FakeNet-NG & Sysmon");
  const [telemetryJson, setTelemetryJson] = useState(
    JSON.stringify({ contacted_domains: ["telemetry.example.invalid"], contacted_ips: ["198.51.100.42"], spawned_processes: ["cmd.exe /c whoami"] }, null, 2),
  );
  const [selectedJobId, setSelectedJobId] = useState<number | null>(null);

  const refresh = async () => {
    const [st, j, sc] = await Promise.all([api.hypervStatus(), api.hypervJobs(), api.hypervScripts()]);
    setStatus(st);
    setJobs(j);
    setScripts(sc.scripts);
    if (j.length && !selectedJobId) setSelectedJobId(j[0].id);
  };

  useEffect(() => {
    if (activeInvestigationId) setInvId(activeInvestigationId);
    else if (investigations[0]?.id && !invId) setInvId(investigations[0].id);
    refresh().catch(() => {});
  }, [activeInvestigationId, investigations]);

  const handleQueueJob = async () => {
    if (!invId) return;
    const job = await api.createSandboxJob({ investigation_id: invId, notes });
    setSelectedJobId(job.id);
    await refresh();
  };

  const handleSubmitTelemetry = async () => {
    if (!selectedJobId) return;
    const parsed = JSON.parse(telemetryJson);
    await api.submitSandboxTelemetry(selectedJobId, { status: "completed", telemetry: parsed, notes: "Telemetry ingested from isolated SandboxVM" });
    await refresh();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white flex items-center gap-2">
          <HardDrive className="h-5 w-5 text-cyan-400" /> Hyper-V Isolated Malware Analysis Laboratory
        </h1>
        <p className="text-xs text-slate-400">
          Host never executes untrusted binaries. Orchestrates isolated Virtual Switch ({status?.expected_vswitch || "SentinelRE-Isolated"}), AnalysisVM (Ghidra/x64dbg/DIE/FLOSS), and snapshotted SandboxVM (Sysmon/FakeNet-NG/Wireshark/Volatility 3).
        </p>
      </div>

      {status && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-slate-400">Host Hyper-V Status</div>
            <div className="mt-1 font-mono text-sm font-bold text-cyan-300">{status.lab_mode}</div>
            <div className="mt-1 text-slate-400">{status.detail}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-slate-400">Network Isolation</div>
            <div className="mt-1 flex items-center gap-1.5 font-semibold text-emerald-400">
              <ShieldCheck className="h-4 w-4" /> vSwitch: {status.expected_vswitch}
            </div>
            <div className="mt-1 text-slate-400">Private/Internal switch with zero host or WAN bridging.</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-slate-400">VM Topology</div>
            <div className="mt-1 font-mono text-slate-200">Static: {status.expected_analysis_vm}</div>
            <div className="font-mono text-slate-200">Sandbox: {status.expected_sandbox_vm} ({status.expected_snapshot})</div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-slate-200">Queue Sandbox Execution Manifest</h2>
          <select value={invId} onChange={(e) => setInvId(Number(e.target.value))} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2">
            {investigations.map((i) => (
              <option key={i.id} value={i.id}>[{i.case_code}] {i.title}</option>
            ))}
          </select>
          <input value={notes} onChange={(e) => setNotes(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2" />
          <button onClick={handleQueueJob} disabled={!invId} className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-40">
            <Play className="h-4 w-4" /> Generate Controlled Sandbox Manifest
          </button>

          <h3 className="pt-2 font-semibold text-slate-300">Sandbox Jobs ({jobs.length})</h3>
          <div className="space-y-2 max-h-56 overflow-y-auto">
            {jobs.map((j) => (
              <div
                key={j.id}
                onClick={() => setSelectedJobId(j.id)}
                className={`cursor-pointer rounded-lg border p-2.5 ${selectedJobId === j.id ? "border-cyan-500 bg-cyan-500/10" : "border-slate-800 bg-slate-950/70"}`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold">Job #{j.id} • Case #{j.investigation_id}</span>
                  <div className="flex gap-1.5">
                    <ProvenanceBadge status={j.job_mode} />
                    <SeverityBadge level={j.status === "completed" ? "benign" : "medium"} />
                  </div>
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-slate-400">{j.script_path}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-slate-200">Ingest Sandbox VM Telemetry (Sysmon / FakeNet-NG)</h2>
          <p className="text-slate-400">Import structured behavioral outputs collected inside the isolated Sandbox VM back into the investigation IOCs &amp; VTGraph.</p>
          <textarea rows={7} value={telemetryJson} onChange={(e) => setTelemetryJson(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-[11px]" />
          <button onClick={handleSubmitTelemetry} disabled={!selectedJobId} className="rounded-lg bg-emerald-600 px-4 py-2 font-semibold text-white hover:bg-emerald-500 disabled:opacity-40">
            Ingest Telemetry into Job #{selectedJobId ?? "—"}
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Hyper-V PowerShell Automation Scripts (`hyperv/`)</h2>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {scripts.map((sc) => (
            <div key={sc.name} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="mb-1.5 font-mono text-xs font-bold text-cyan-300">{sc.name}</div>
              <pre className="max-h-40 overflow-auto font-mono text-[10px] text-slate-300">{sc.content}</pre>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
