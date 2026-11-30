import React, { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { Download, Expand, RefreshCw, Search } from "lucide-react";
import { api } from "../api/client";
import { useTheme } from "../context/ThemeContext";
import type { GraphPayload, Investigation } from "../types";
import { SeverityBadge } from "../components/Badges";

const NODE_COLORS: Record<string, string> = {
  url: "#0ea5e9",
  domain: "#22d3ee",
  subdomain: "#38bdf8",
  ip: "#a855f7",
  asn: "#6366f1",
  dns_record: "#64748b",
  ssl_cert: "#10b981",
  email: "#eab308",
  file: "#f97316",
  yara_rule: "#ef4444",
  osint_source: "#ec4899",
  investigation: "#f59e0b",
};

export function VtGraphExplorerPage({
  activeInvestigationId,
  investigations,
  onSelectInvestigation,
}: {
  activeInvestigationId?: number;
  investigations: Investigation[];
  onSelectInvestigation: (id: number) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const { theme } = useTheme();
  const isDark = theme === "dark";

  const targetId = activeInvestigationId ?? investigations[0]?.id;
  const [graphData, setGraphData] = useState<GraphPayload | null>(null);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [search, setSearch] = useState("");
  const [minSeverity, setMinSeverity] = useState("informational");
  const [layoutName, setLayoutName] = useState("cose");
  const [loading, setLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");

  const loadGraph = async () => {
    if (!targetId) return;
    setLoading(true);
    try {
      const data = await api.getGraph(targetId, { search: search || undefined, min_severity: minSeverity });
      setGraphData(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadGraph();
  }, [targetId, minSeverity]);

  useEffect(() => {
    if (!containerRef.current || !graphData) return;

    const elements: cytoscape.ElementDefinition[] = [
      ...graphData.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label.length > 26 ? `${n.label.slice(0, 24)}..` : n.label,
          fullLabel: n.label,
          node_type: n.node_type,
          severity: n.severity,
          risk_score: n.risk_score,
          metadata: n.metadata,
          color: NODE_COLORS[n.node_type] || "#94a3b8",
          borderColor: n.severity === "critical" ? "#ef4444" : n.severity === "high" ? "#f97316" : "#1e293b",
        },
      })),
      ...graphData.edges.map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          relationship: e.relationship,
        },
      })),
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            "border-color": "data(borderColor)",
            "border-width": 3,
            label: "data(label)",
            color: isDark ? "#e2e8f0" : "#0f172a",
            "font-size": "10px",
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: 30,
            height: 30,
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-color": isDark ? "#ffffff" : "#0284c7",
            "border-width": 4,
            width: 38,
            height: 38,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": isDark ? "#475569" : "#94a3b8",
            "target-arrow-color": isDark ? "#64748b" : "#64748b",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(relationship)",
            "font-size": "8px",
            color: isDark ? "#94a3b8" : "#475569",
            "text-rotation": "autorotate",
          },
        },
      ],
      layout: { name: layoutName, animate: false } as any,
    });

    cy.on("tap", "node", (evt) => {
      setSelectedNode(evt.target.data());
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
    };
  }, [graphData, layoutName, isDark]);

  const handleExpand = async () => {
    if (!targetId || !selectedNode?.id) return;
    setLoading(true);
    try {
      const res = await api.expandGraphNode(targetId, selectedNode.id);
      setGraphData(res);
      setStatusMsg(`Expanded ${selectedNode.fullLabel}: +${res.added_relationships} relationships`);
    } finally {
      setLoading(false);
    }
  };

  const handleExportPng = () => {
    if (!cyRef.current) return;
    const png = cyRef.current.png({ bg: isDark ? "#020617" : "#f8fafc", full: true });
    const a = document.createElement("a");
    a.href = png;
    a.download = `vtgraph_case_${targetId}.png`;
    a.click();
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">VTGraph-Inspired Relationship Explorer</h1>
          <p className="text-xs text-slate-400">Self-hosted entity correlation graph across domains, IPs, ASNs, TLS certificates, files, YARA hits, and OSINT (zero VirusTotal API).</p>
        </div>
        {targetId && (
          <div className="flex flex-wrap gap-2">
            <a href={`/api/graph/${targetId}/export?fmt=json`} className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800">
              <Download className="h-3.5 w-3.5" /> JSON
            </a>
            <a href={`/api/graph/${targetId}/export?fmt=graphml`} className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800">
              <Download className="h-3.5 w-3.5" /> GraphML
            </a>
            <button onClick={handleExportPng} className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800">
              <Download className="h-3.5 w-3.5" /> PNG
            </button>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-3 text-xs">
        <select
          value={targetId ?? ""}
          onChange={(e) => onSelectInvestigation(Number(e.target.value))}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        >
          {investigations.map((i) => (
            <option key={i.id} value={i.id}>[{i.case_code}] {i.title}</option>
          ))}
        </select>

        <div className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1">
          <Search className="h-3.5 w-3.5 text-slate-500" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter / pivot entity..."
            className="bg-transparent text-xs text-slate-100 focus:outline-none"
          />
        </div>

        <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5">
          <option value="informational">All Severities</option>
          <option value="low">Low+</option>
          <option value="medium">Medium+</option>
          <option value="high">High+</option>
          <option value="critical">Critical Only</option>
        </select>

        <select value={layoutName} onChange={(e) => setLayoutName(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5">
          <option value="cose">Force-Directed (CoSE)</option>
          <option value="breadthfirst">Hierarchical Tree</option>
          <option value="concentric">Concentric</option>
          <option value="circle">Circle</option>
        </select>

        <button onClick={loadGraph} className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Apply
        </button>

        {graphData && (
          <span className="ml-auto font-mono text-slate-400">
            Nodes: {graphData.node_count} | Edges: {graphData.edge_count}
          </span>
        )}
      </div>

      {statusMsg && <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-300">{statusMsg}</div>}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="relative h-[540px] rounded-xl border border-slate-800 bg-slate-950 lg:col-span-3">
          <div ref={containerRef} className="h-full w-full" />
          {!targetId && (
            <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-500">
              Create or run an investigation first to visualize entity relationships.
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">Node Inspector &amp; Pivot</h2>
          {selectedNode ? (
            <div className="space-y-3 text-xs">
              <div>
                <div className="text-slate-400">Entity Type</div>
                <div className="font-mono font-bold uppercase text-cyan-300">{selectedNode.node_type}</div>
              </div>
              <div>
                <div className="text-slate-400">Identifier</div>
                <div className="break-all font-mono text-slate-100">{selectedNode.fullLabel}</div>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Severity</span>
                <SeverityBadge level={selectedNode.severity} />
              </div>
              <button
                onClick={handleExpand}
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-3 py-2 font-semibold text-white hover:bg-indigo-500"
              >
                <Expand className="h-3.5 w-3.5" /> Expand &amp; Pivot Node
              </button>
              <div>
                <div className="mb-1 text-slate-400">Node Metadata</div>
                <pre className="max-h-56 overflow-auto rounded bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
                  {JSON.stringify(selectedNode.metadata || {}, null, 2)}
                </pre>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Click any node in the graph to inspect attributes, pivot across cases, or expand live DNS/TLS/IP relationships.</p>
          )}

          <div className="border-t border-slate-800 pt-3">
            <div className="mb-2 text-[11px] font-semibold uppercase text-slate-400">Entity Legend</div>
            <div className="grid grid-cols-2 gap-1.5 text-[11px]">
              {Object.entries(NODE_COLORS).map(([k, color]) => (
                <div key={k} className="flex items-center gap-1.5 text-slate-300">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: color }} />
                  <span>{k}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
