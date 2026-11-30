import React, { useEffect, useState } from "react";
import { Network } from "lucide-react";
import { api } from "../api/client";
import { ProvenanceBadge } from "../components/Badges";

export function InfrastructureExplorerPage({ activeInvestigationId }: { activeInvestigationId?: number }) {
  const [data, setData] = useState<any>({ domains: [], ips: [], certificates: [], urls: [] });
  const [tab, setTab] = useState<"domains" | "ips" | "certs">("domains");

  useEffect(() => {
    api.listInfraRecords(activeInvestigationId).then(setData).catch(() => {});
  }, [activeInvestigationId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Network className="h-5 w-5 text-cyan-400" /> Infrastructure Explorer
          </h1>
          <p className="text-xs text-slate-400">Deep inspection of DNS records, RDAP ownership, subdomains, ASN/BGP allocations, and X.509 SSL certificates.</p>
        </div>
        <div className="flex rounded-lg border border-slate-800 bg-slate-900 p-1 text-xs">
          {(["domains", "ips", "certs"] as const).map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`rounded-md px-3 py-1.5 font-medium capitalize ${tab === t ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-white"}`}
            >
              {t === "domains" ? `Domains & DNS (${data.domains.length})` : t === "ips" ? `IP & ASN (${data.ips.length})` : `TLS Certs (${data.certificates.length})`}
            </button>
          ))}
        </div>
      </div>

      {tab === "domains" && (
        <div className="space-y-4">
          {data.domains.map((d: any) => (
            <div key={d.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-base font-bold text-cyan-300">{d.domain}</span>
                  <span className="ml-3 text-xs text-slate-400">Registrar: {d.registrar || "Unavailable"}</span>
                </div>
                <ProvenanceBadge status={d.data_status} />
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
                <div className="rounded-lg bg-slate-950/70 p-3">
                  <div className="text-slate-400">Created / Expires</div>
                  <div className="mt-1 font-mono text-slate-200">{d.whois_created || "N/A"} ➔ {d.whois_expires || "N/A"}</div>
                </div>
                <div className="rounded-lg bg-slate-950/70 p-3">
                  <div className="text-slate-400">Discovered Subdomains ({d.subdomains?.length || 0})</div>
                  <div className="mt-1 max-h-20 overflow-y-auto font-mono text-[11px] text-emerald-300">
                    {d.subdomains?.length ? d.subdomains.join(", ") : "None discovered"}
                  </div>
                </div>
                <div className="rounded-lg bg-slate-950/70 p-3">
                  <div className="text-slate-400">Contact / Abuse Emails</div>
                  <div className="mt-1 font-mono text-[11px] text-amber-300">{d.emails?.length ? d.emails.join(", ") : "None exposed"}</div>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 md:grid-cols-4 text-xs">
                {Object.entries(d.dns_records || {}).map(([rtype, vals]: [string, any]) => (
                  <div key={rtype} className="rounded border border-slate-800 bg-slate-950/60 p-2">
                    <div className="font-mono text-[11px] font-bold text-cyan-400">{rtype}</div>
                    <div className="mt-1 max-h-20 overflow-y-auto font-mono text-[11px] text-slate-300">
                      {Array.isArray(vals) && vals.length > 0 ? vals.join("\n") : "—"}
                    </div>
                  </div>
                ))}
              </div>
              {d.historical_dns?.note && (
                <div className="text-[11px] text-slate-500">Historical DNS: {d.historical_dns.note}</div>
              )}
            </div>
          ))}
          {data.domains.length === 0 && <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-xs text-slate-500">No domain records analyzed yet.</div>}
        </div>
      )}

      {tab === "ips" && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">IP Address</th>
                <th className="py-2 pr-4">ASN</th>
                <th className="py-2 pr-4">Organization</th>
                <th className="py-2 pr-4">BGP Prefix</th>
                <th className="py-2 pr-4">Country</th>
                <th className="py-2 pr-4">PTR</th>
                <th className="py-2">Shared Domains</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.ips.map((ip: any) => (
                <tr key={ip.id}>
                  <td className="py-2.5 pr-4 font-mono text-cyan-300">{ip.ip_address}</td>
                  <td className="py-2.5 pr-4 font-mono">{ip.asn || "—"}</td>
                  <td className="py-2.5 pr-4">{ip.asn_org || "—"}</td>
                  <td className="py-2.5 pr-4 font-mono">{ip.bgp_prefix || "—"}</td>
                  <td className="py-2.5 pr-4">{ip.country_code || "—"}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">{ip.ptr_record || "—"}</td>
                  <td className="py-2.5 font-mono text-[11px] text-amber-300">{(ip.shared_domains || []).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "certs" && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Domain</th>
                <th className="py-2 pr-4">SHA-256 Fingerprint</th>
                <th className="py-2 pr-4">Issuer</th>
                <th className="py-2 pr-4">Validity</th>
                <th className="py-2 pr-4">Flags</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.certificates.map((c: any) => (
                <tr key={c.id}>
                  <td className="py-2.5 pr-4 font-mono text-cyan-300">{c.domain}</td>
                  <td className="py-2.5 pr-4 font-mono text-[11px]">{c.sha256_fingerprint ? `${c.sha256_fingerprint.slice(0, 24)}...` : "—"}</td>
                  <td className="py-2.5 pr-4 text-slate-300 max-w-xs truncate">{c.issuer || "—"}</td>
                  <td className="py-2.5 pr-4 font-mono text-[11px]">{c.not_before?.slice(0, 10)} ➔ {c.not_after?.slice(0, 10)}</td>
                  <td className="py-2.5 pr-4">
                    {c.is_self_signed && <span className="mr-1 rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] text-red-300">SELF-SIGNED</span>}
                    {c.is_expired && <span className="rounded bg-orange-500/20 px-1.5 py-0.5 text-[10px] text-orange-300">EXPIRED</span>}
                    {!c.is_self_signed && !c.is_expired && <span className="text-slate-500">OK</span>}
                  </td>
                  <td className="py-2.5"><ProvenanceBadge status={c.data_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
