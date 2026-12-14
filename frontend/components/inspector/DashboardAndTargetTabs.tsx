"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ExternalLink,
  FolderTree,
  Globe,
  Plus,
  ShieldAlert,
  Target,
  Trash2,
  X,
} from "./Icons";
import type { DesktopHttpHistoryEvent } from "../../lib/desktopBridge";
import {
  addScopeHost,
  clearPassiveIssues,
  isHostInScope,
  removeScopeHost,
  sendItemToRepeater,
  setExcludeOutOfScope,
  setInspectorNavigation,
  type InspectorStoreState,
} from "../../lib/inspectorStore";
import { extractQueryParams } from "../../lib/inspectorUtils";

type CommonInspectorProps = {
  store: InspectorStoreState;
  history: DesktopHttpHistoryEvent[];
  onClearHistory?: () => void;
  onLaunchTool?: (subMode: string, seed?: string) => void;
  onSyncInterceptScope?: (enabled: boolean, allRes: boolean, hosts: string[]) => void;
};

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/20 text-red-300 border-red-500/40",
  high: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  info: "bg-zinc-700/30 text-zinc-300 border-zinc-600/40",
};

export function DashboardTab({
  store,
  history,
}: CommonInspectorProps) {
  const uniqueHosts = useMemo(() => new Set(history.map((h) => h.host).filter(Boolean)).size, [history]);
  const sevCounts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const iss of store.passiveIssues) {
      c[iss.severity] += 1;
    }
    return c;
  }, [store.passiveIssues]);

  return (
    <div className="space-y-4">
      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">HTTP Captured</div>
          <div className="mt-1 text-xl font-semibold text-zinc-100">{history.length}</div>
          <div className="mt-0.5 text-[11px] text-zinc-400">{uniqueHosts} host(s) observed</div>
        </div>
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Intercept Queue</div>
          <div className="mt-1 text-xl font-semibold text-zinc-100">
            {store.interceptQueue.length}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-400">
            {store.interceptEnabled ? (
              <span className="text-rose-400 font-medium">Intercept Active</span>
            ) : (
              "Pass-through mode"
            )}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Passive Issues</div>
          <div className="mt-1 text-xl font-semibold text-zinc-100">
            {store.passiveIssues.length}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-400">
            {sevCounts.critical + sevCounts.high} High/Crit · {sevCounts.medium} Med
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Target Scope</div>
          <div className="mt-1 text-xl font-semibold text-zinc-100">
            {store.scopeHosts.length === 0 ? "All Hosts" : `${store.scopeHosts.length} Host(s)`}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-400">
            {store.excludeOutOfScope ? "Strict scope filter ON" : "Showing all traffic"}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Organizer & WS</div>
          <div className="mt-1 text-xl font-semibold text-zinc-100">
            {store.organizerItems.length} / {store.wsHistory.length}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-400">Saved items / WebSockets</div>
        </div>
      </div>

      {/* Main Split: Passive Advisory Stream + Live Event Log */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              Passive Security Audit Summary
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setInspectorNavigation("audit")}
                className="text-[11px] text-rose-300 hover:text-rose-200"
              >
                Open Full Audit →
              </button>
              {store.passiveIssues.length > 0 && (
                <button
                  type="button"
                  onClick={clearPassiveIssues}
                  className="text-[11px] text-zinc-400 hover:text-zinc-200"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          {store.passiveIssues.length === 0 ? (
            <div className="py-10 text-center text-xs text-zinc-500">
              Browse websites or send requests in Repeater to run automatic non-intrusive passive checks (HSTS, CSP, cookies, CORS, banners, leaked keys/source maps).
            </div>
          ) : (
            <div className="space-y-2 max-h-[340px] overflow-y-auto pr-1">
              {store.passiveIssues.slice(0, 14).map((iss) => (
                <div
                  key={iss.id}
                  className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-2.5 flex items-start justify-between gap-3"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`text-[10px] uppercase px-1.5 py-0.5 rounded border ${
                          SEV_STYLE[iss.severity] || SEV_STYLE.info
                        }`}
                      >
                        {iss.severity}
                      </span>
                      <span className="text-xs font-medium text-zinc-100 truncate">
                        {iss.title}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-zinc-400 truncate">
                      {iss.method} {iss.url}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => sendItemToRepeater({ method: iss.method, url: iss.url })}
                    className="shrink-0 text-[11px] px-2 py-1 rounded border border-zinc-700/80 text-zinc-300 hover:border-rose-500/50 hover:text-rose-200"
                  >
                    Inspect
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <Activity className="w-4 h-4 text-rose-400" />
              Engine Event Log
            </div>
            <button
              type="button"
              onClick={() => setInspectorNavigation("logger")}
              className="text-[11px] text-rose-300 hover:text-rose-200"
            >
              Open Logger →
            </button>
          </div>

          <div className="space-y-1.5 max-h-[340px] overflow-y-auto pr-1 font-mono text-[11px]">
            {store.eventLogs.slice(0, 20).map((ev) => (
              <div
                key={ev.id}
                className="rounded border border-zinc-800/60 bg-zinc-950/60 px-2.5 py-1.5"
              >
                <div className="flex items-center justify-between text-zinc-500 text-[10px]">
                  <span>[{ev.module}]</span>
                  <span>{new Date(ev.ts).toLocaleTimeString()}</span>
                </div>
                <div
                  className={
                    ev.level === "alert"
                      ? "text-rose-300"
                      : ev.level === "warn"
                      ? "text-amber-300"
                      : "text-zinc-300"
                  }
                >
                  {ev.message}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Quick Launch Workflows */}
      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/40 p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="text-zinc-400">
          Authorized inspection workflow: Configure Target Scope → Capture/Intercept in Proxy → Replay in Repeater → Track findings in Passive Audit & Organizer.
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setInspectorNavigation("target")}
            className="px-2.5 py-1 rounded-md border border-zinc-700 text-zinc-200 hover:border-rose-500/50"
          >
            Configure Scope
          </button>
          <button
            type="button"
            onClick={() => setInspectorNavigation("proxy", "intercept")}
            className="px-2.5 py-1 rounded-md bg-rose-600/20 border border-rose-500/40 text-rose-200 hover:bg-rose-600/30"
          >
            Open Proxy Intercept
          </button>
        </div>
      </div>
    </div>
  );
}

export function TargetTab({
  store,
  history,
  onLaunchTool,
  onSyncInterceptScope,
}: CommonInspectorProps) {
  const [newScopeInput, setNewScopeInput] = useState("");
  const [selectedHost, setSelectedHost] = useState<string | null>(null);

  const siteMap = useMemo(() => {
    const map = new Map<
      string,
      {
        host: string;
        count: number;
        inScope: boolean;
        endpoints: Map<string, { method: string; url: string; status: number; params: string[] }>;
      }
    >();

    for (const h of history) {
      if (!h.host) continue;
      const hostInScope = isHostInScope(h.host, store.scopeHosts);
      if (store.excludeOutOfScope && !hostInScope) continue;

      if (!map.has(h.host)) {
        map.set(h.host, {
          host: h.host,
          count: 0,
          inScope: hostInScope,
          endpoints: new Map(),
        });
      }
      const entry = map.get(h.host)!;
      entry.count += 1;
      const key = `${h.method} ${h.path}`;
      if (!entry.endpoints.has(key)) {
        const qp = extractQueryParams(h.url).map((p) => p.key);
        entry.endpoints.set(key, {
          method: h.method,
          url: h.url,
          status: h.status,
          params: Array.from(new Set(qp)),
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => b.count - a.count);
  }, [history, store.scopeHosts, store.excludeOutOfScope]);

  const activeHost = selectedHost ?? siteMap[0]?.host ?? null;
  const activeHostEntry = siteMap.find((s) => s.host === activeHost) ?? null;
  const hostIssues = useMemo(
    () => (activeHost ? store.passiveIssues.filter((i) => i.host === activeHost) : []),
    [store.passiveIssues, activeHost],
  );

  const handleAddScope = () => {
    if (!newScopeInput.trim()) return;
    const clean = newScopeInput
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .split("/")[0]
      .split(":")[0];
    addScopeHost(clean);
    const nextHosts = store.scopeHosts.includes(clean)
      ? store.scopeHosts
      : [...store.scopeHosts, clean];
    onSyncInterceptScope?.(store.interceptEnabled, store.interceptAllResources, nextHosts);
    setNewScopeInput("");
  };

  const handleRemoveScope = (host: string) => {
    removeScopeHost(host);
    const nextHosts = store.scopeHosts.filter((h) => h !== host);
    onSyncInterceptScope?.(store.interceptEnabled, store.interceptAllResources, nextHosts);
  };

  return (
    <div className="space-y-4">
      {/* Scope Control Bar */}
      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
            <Target className="w-4 h-4 text-rose-400" />
            Target Scope Rules
            <span className="text-[11px] font-normal text-zinc-400">
              (Leave empty to monitor all hosts; add domains like example.com to focus Intercept & Site Map)
            </span>
          </div>
          <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={store.excludeOutOfScope}
              onChange={(e) => setExcludeOutOfScope(e.target.checked)}
              className="accent-rose-500"
            />
            Show only in-scope items
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={newScopeInput}
            onChange={(e) => setNewScopeInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleAddScope()}
            placeholder="Add domain or URL to scope (e.g. api.example.com)"
            className="flex-1 min-w-[220px] rounded-lg border border-zinc-700/80 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 outline-none focus:border-rose-500/60"
          />
          <button
            type="button"
            onClick={handleAddScope}
            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600/20 border border-rose-500/40 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-600/30"
          >
            <Plus className="w-3.5 h-3.5" /> Add to Scope
          </button>
        </div>

        {store.scopeHosts.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {store.scopeHosts.map((host) => (
              <span
                key={host}
                className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/10 px-2.5 py-0.5 text-[11px] text-rose-200 font-mono"
              >
                {host}
                <button
                  type="button"
                  onClick={() => handleRemoveScope(host)}
                  aria-label={`Remove ${host}`}
                  className="hover:text-white"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Site Map Master/Detail */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-3 space-y-2 max-h-[460px] overflow-y-auto">
          <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200 px-1">
            <FolderTree className="w-4 h-4 text-rose-400" />
            Observed Hosts ({siteMap.length})
          </div>
          {siteMap.length === 0 ? (
            <div className="py-10 text-center text-xs text-zinc-500">
              No hosts recorded yet. Open a site in any browser tab.
            </div>
          ) : (
            siteMap.map((entry) => (
              <button
                key={entry.host}
                type="button"
                onClick={() => setSelectedHost(entry.host)}
                className={`w-full text-left rounded-lg border px-3 py-2 text-xs transition ${
                  activeHost === entry.host
                    ? "border-rose-500/50 bg-rose-500/10 text-zinc-100"
                    : "border-zinc-800/70 bg-zinc-950/40 text-zinc-300 hover:border-zinc-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono truncate flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
                    {entry.host}
                  </span>
                  <span className="text-[11px] text-zinc-400 shrink-0">
                    {entry.endpoints.size} ep
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between text-[10px] text-zinc-500">
                  <span>{entry.count} requests</span>
                  {store.scopeHosts.length > 0 && (
                    <span className={entry.inScope ? "text-emerald-400" : "text-zinc-500"}>
                      {entry.inScope ? "In Scope" : "Out of Scope"}
                    </span>
                  )}
                </div>
              </button>
            ))
          )}
        </div>

        <div className="lg:col-span-8 space-y-4">
          <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
            {activeHostEntry ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2.5">
                  <div>
                    <div className="text-sm font-mono font-semibold text-zinc-100">
                      {activeHostEntry.host}
                    </div>
                    <div className="text-[11px] text-zinc-400">
                      {activeHostEntry.endpoints.size} unique endpoints · {hostIssues.length} passive issues
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {!store.scopeHosts.includes(activeHostEntry.host.split(":")[0].toLowerCase()) && (
                      <button
                        type="button"
                        onClick={() => addScopeHost(activeHostEntry.host)}
                        className="px-2.5 py-1 rounded border border-zinc-700 text-[11px] text-zinc-200 hover:border-rose-500/50"
                      >
                        + Add Host to Scope
                      </button>
                    )}
                    {onLaunchTool && (
                      <>
                        <button
                          type="button"
                          onClick={() => onLaunchTool("shield-url", `https://${activeHostEntry.host}`)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/10 text-[11px] text-rose-200 hover:bg-rose-500/20"
                        >
                          <ExternalLink className="w-3 h-3" /> AppSec Scan
                        </button>
                        <button
                          type="button"
                          onClick={() => onLaunchTool("gold-url", `https://${activeHostEntry.host}`)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-zinc-700 text-[11px] text-zinc-200 hover:border-rose-500/50"
                        >
                          Crawl & Traffic
                        </button>
                      </>
                    )}
                  </div>
                </div>

                <div className="max-h-[270px] overflow-y-auto divide-y divide-zinc-800/60">
                  {Array.from(activeHostEntry.endpoints.values()).map((ep) => (
                    <div
                      key={`${ep.method}-${ep.url}`}
                      className="py-2 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2 font-mono">
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-200">
                            {ep.method}
                          </span>
                          <span
                            className={`text-[10px] ${
                              ep.status >= 400
                                ? "text-rose-400"
                                : ep.status >= 300
                                ? "text-amber-300"
                                : "text-emerald-400"
                            }`}
                          >
                            {ep.status}
                          </span>
                          <span className="text-zinc-200 truncate">{ep.url}</span>
                        </div>
                        {ep.params.length > 0 && (
                          <div className="text-[10px] text-zinc-400 font-mono">
                            Query params: {ep.params.join(", ")}
                          </div>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => sendItemToRepeater({ method: ep.method, url: ep.url })}
                        className="shrink-0 px-2 py-1 rounded border border-zinc-700 text-[11px] text-zinc-300 hover:border-rose-500/50 hover:text-rose-200"
                      >
                        Send to Repeater
                      </button>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="py-12 text-center text-xs text-zinc-500">
                Select a host from the tree to inspect discovered endpoints, query parameters, and passive findings.
              </div>
            )}
          </div>

          {activeHost && (
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                Passive Findings for {activeHost} ({hostIssues.length})
              </div>
              {hostIssues.length === 0 ? (
                <div className="text-xs text-zinc-500">No passive header/body findings logged for this host yet.</div>
              ) : (
                <div className="space-y-1.5 max-h-[150px] overflow-y-auto">
                  {hostIssues.map((iss) => (
                    <div
                      key={iss.id}
                      className="rounded border border-zinc-800 bg-zinc-950/60 px-2.5 py-1.5 text-xs flex items-center justify-between gap-2"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={`text-[10px] uppercase px-1.5 py-0.5 rounded border ${SEV_STYLE[iss.severity]}`}>
                          {iss.severity}
                        </span>
                        <span className="text-zinc-200 truncate">{iss.title}</span>
                      </div>
                      <span className="text-[10px] text-zinc-500 shrink-0">{iss.category}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export { Trash2 };
