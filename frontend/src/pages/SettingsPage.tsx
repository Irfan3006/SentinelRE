import React, { useEffect, useState } from "react";
import { Moon, Save, Settings, Sun } from "lucide-react";
import { api } from "../api/client";
import { useTheme } from "../context/ThemeContext";

export function SettingsPage() {
  const { theme, setTheme } = useTheme();
  const [cfg, setCfg] = useState<any>(null);
  const [rules, setRules] = useState<{ filename: string; size_bytes: number; content: string }[]>([]);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api.getSettings().then(setCfg).catch(() => {});
    api.getYaraRules().then((r) => setRules(r.rules)).catch(() => {});
  }, []);

  const handleSave = async () => {
    if (!cfg) return;
    const updated = await api.updateSettings({
      enable_live_network_intel: cfg.enable_live_network_intel,
      enable_osint_feeds: cfg.enable_osint_feeds,
      allow_private_fetch_targets: cfg.allow_private_fetch_targets,
      hyperv_vswitch_name: cfg.hyperv_vswitch_name,
      hyperv_analysis_vm: cfg.hyperv_analysis_vm,
      hyperv_sandbox_vm: cfg.hyperv_sandbox_vm,
      hyperv_sandbox_snapshot: cfg.hyperv_sandbox_snapshot,
    });
    setCfg(updated);
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  if (!cfg) return <div className="text-xs text-slate-400">Loading platform settings...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white flex items-center gap-2">
          <Settings className="h-5 w-5 text-cyan-400" /> Platform Configuration &amp; YARA Rules
        </h1>
        <p className="text-xs text-slate-400">Control local network intelligence toggles, SSRF safeguards, Hyper-V names, appearance theme, and inspect active YARA signatures.</p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3 text-xs">
        <h2 className="text-sm font-semibold text-slate-200">Appearance &amp; Theme</h2>
        <p className="text-slate-400">Switch between Dark Mode (SOC default) and high-contrast Light Mode across all dashboards, charts, and Cytoscape graphs.</p>
        <div className="flex flex-wrap gap-3 pt-1">
          <button
            type="button"
            onClick={() => setTheme("dark")}
            className={`flex items-center gap-2 rounded-lg border px-4 py-2 font-semibold transition ${
              theme === "dark"
                ? "border-cyan-500 bg-cyan-500/15 text-cyan-300"
                : "border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Moon className="h-4 w-4" /> Dark Mode (Default)
          </button>
          <button
            type="button"
            onClick={() => setTheme("light")}
            className={`flex items-center gap-2 rounded-lg border px-4 py-2 font-semibold transition ${
              theme === "light"
                ? "border-cyan-600 bg-cyan-500/15 text-cyan-700"
                : "border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Sun className="h-4 w-4 text-amber-500" /> Light Mode
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4 text-xs">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="space-y-2.5">
            <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.enable_live_network_intel} onChange={(e) => setCfg({ ...cfg, enable_live_network_intel: e.target.checked })} /> Enable Live Public DNS / RDAP / TLS / crt.sh Queries</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.enable_osint_feeds} onChange={(e) => setCfg({ ...cfg, enable_osint_feeds: e.target.checked })} /> Enable Public Threat Intel Feeds (URLhaus / Feodo / OpenPhish)</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.allow_private_fetch_targets} onChange={(e) => setCfg({ ...cfg, allow_private_fetch_targets: e.target.checked })} /> Allow Private Network Targets (Disable only for isolated lab testing)</label>
            <div className="pt-2 font-mono text-[11px] text-slate-400">Quarantine Directory: {cfg.quarantine_dir}</div>
          </div>

          <div className="space-y-2">
            <div>
              <label className="mb-1 block text-slate-400">Hyper-V Isolated vSwitch</label>
              <input value={cfg.hyperv_vswitch_name} onChange={(e) => setCfg({ ...cfg, hyperv_vswitch_name: e.target.value })} className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono" />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Hyper-V Sandbox VM / Clean Snapshot</label>
              <div className="grid grid-cols-2 gap-2">
                <input value={cfg.hyperv_sandbox_vm} onChange={(e) => setCfg({ ...cfg, hyperv_sandbox_vm: e.target.value })} className="rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono" />
                <input value={cfg.hyperv_sandbox_snapshot} onChange={(e) => setCfg({ ...cfg, hyperv_sandbox_snapshot: e.target.value })} className="rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono" />
              </div>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button onClick={handleSave} className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500">
            <Save className="h-3.5 w-3.5" /> Save Settings
          </button>
          {saved && <span className="text-emerald-400">Settings updated cleanly.</span>}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Loaded Local YARA Rules ({rules.length})</h2>
        <div className="space-y-3">
          {rules.map((r) => (
            <div key={r.filename} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="mb-1 font-mono text-xs font-bold text-cyan-300">{r.filename} ({r.size_bytes} B)</div>
              <pre className="max-h-48 overflow-auto font-mono text-[11px] text-slate-300">{r.content}</pre>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
