import React from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  Binary,
  Code2,
  Database,
  FileText,
  Globe,
  HardDrive,
  History,
  LayoutDashboard,
  Moon,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  Sun,
  Tags,
} from "lucide-react";
import { useTheme } from "../context/ThemeContext";
import type { Investigation } from "../types";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/urls", label: "URL Intelligence", icon: Globe },
  { to: "/infrastructure", label: "Infrastructure Explorer", icon: Network },
  { to: "/graph", label: "VTGraph Explorer", icon: Activity },
  { to: "/source-scanner", label: "Source Code Scanner", icon: Code2 },
  { to: "/file-analyzer", label: "File Analyzer", icon: Binary },
  { to: "/dataset", label: "Malware Dataset", icon: Database },
  { to: "/labeling", label: "Automated Labeling", icon: Tags },
  { to: "/osint", label: "OSINT Intelligence", icon: Radar },
  { to: "/hyperv", label: "Hyper-V Lab", icon: HardDrive },
  { to: "/investigations", label: "Investigation History", icon: History },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Layout({
  children,
  investigations,
  activeInvestigationId,
  onSelectInvestigation,
  onNewInvestigation,
}: {
  children: React.ReactNode;
  investigations: Investigation[];
  activeInvestigationId: number | undefined;
  onSelectInvestigation: (id: number | undefined) => void;
  onNewInvestigation: () => void;
}) {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === "dark";

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 transition-colors duration-200">
      <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-slate-200 dark:border-slate-800/90 bg-white dark:bg-slate-950/95 transition-colors">
        <div className="flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800/80 px-4 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 ring-1 ring-cyan-500/30">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-slate-900 dark:text-white">SentinelRE</div>
            <div className="text-[11px] font-medium text-cyan-700 dark:text-cyan-400/90">Malware Audit &amp; RE</div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition ${
                    isActive
                      ? "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 ring-1 ring-cyan-500/30"
                      : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-900 hover:text-slate-900 dark:hover:text-slate-100"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 dark:border-slate-800/80 p-3 text-[11px] text-slate-500">
          <div className="flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400 font-medium">
            <span className="h-2 w-2 rounded-full bg-emerald-500 dark:bg-emerald-400" />
            Host Execution: BLOCKED
          </div>
          <div className="mt-1">Localhost Mode (127.0.0.1)</div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800/80 bg-white/90 dark:bg-slate-950/90 px-6 py-3 backdrop-blur transition-colors">
          <div className="flex items-center gap-3">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">Active Case:</span>
            <select
              value={activeInvestigationId ?? ""}
              onChange={(e) => onSelectInvestigation(e.target.value ? Number(e.target.value) : undefined)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">-- Auto-create New Case on Action --</option>
              {investigations.map((inv) => (
                <option key={inv.id} value={inv.id}>
                  [{inv.case_code}] {inv.title} ({inv.severity.toUpperCase()})
                </option>
              ))}
            </select>
            <button
              onClick={onNewInvestigation}
              className="rounded-lg border border-cyan-600/40 dark:border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-700 dark:text-cyan-300 hover:bg-cyan-500/20"
            >
              + New Investigation
            </button>
          </div>
          <div className="flex items-center gap-2.5 text-xs text-slate-500 dark:text-slate-400">
            <span className="hidden sm:inline-block rounded bg-slate-100 dark:bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-700 dark:text-slate-300 ring-1 ring-slate-200 dark:ring-slate-800">
              No Paid APIs • Zero VT Dependency
            </span>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
              title={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
              className="flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              {isDark ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" />
                  <span>Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-indigo-600" />
                  <span>Dark</span>
                </>
              )}
            </button>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
