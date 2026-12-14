"use client";

import { useMemo, useState } from "react";
import {
  BookmarkPlus,
  Download,
  FastForward,
  PauseCircle,
  Play,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wifi,
  XCircle,
} from "./Icons";
import {
  getDesktopBridge,
  type DesktopHttpHistoryEvent,
  type DesktopMatchReplaceRule,
} from "../../lib/desktopBridge";
import {
  addOrganizerItem,
  addScopeHost,
  clearInterceptQueue,
  clearPassiveIssues,
  clearWsHistory,
  isHostInScope,
  pushEventLog,
  removeInterceptRequest,
  sendItemToRepeater,
  sendToComparer,
  setInspectorNavigation,
  setInterceptState,
  setMatchReplaceRules,
  type InspectorStoreState,
  type ProxySubTabId,
} from "../../lib/inspectorStore";
import {
  exportAuditMarkdown,
  exportHttpCsv,
  formatHeaderLines,
  parseHeaderLines,
  triggerDownloadFile,
} from "../../lib/inspectorUtils";

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/20 text-red-300 border-red-500/40",
  high: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  info: "bg-zinc-700/30 text-zinc-300 border-zinc-600/40",
};

type ProxyTabProps = {
  store: InspectorStoreState;
  history: DesktopHttpHistoryEvent[];
  onClearHistory: () => void;
};

export function ProxyTab({ store, history, onClearHistory }: ProxyTabProps) {
  const bridge = typeof window !== "undefined" ? getDesktopBridge() : null;
  const subTab = store.proxySubTab;

  // Intercept drafts stored by requestId so switching queue items avoids useEffect setState
  const [headerDrafts, setHeaderDrafts] = useState<Record<string, string>>({});

  // HTTP History filters
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "2xx" | "3xx" | "4xx5xx">("all");
  const [onlyScope, setOnlyScope] = useState(false);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);

  // Match & Replace composer
  const [mrPhase, setMrPhase] = useState<DesktopMatchReplaceRule["phase"]>("request-header");
  const [mrHeader, setMrHeader] = useState("X-Custom-Header");
  const [mrMatch, setMrMatch] = useState("");
  const [mrReplace, setMrReplace] = useState("");
  const [mrRegex, setMrRegex] = useState(false);

  const headIntercept = store.interceptQueue[0] ?? null;
  const headDraftText = headIntercept
    ? headerDrafts[headIntercept.requestId] ?? formatHeaderLines(headIntercept.headers)
    : "";

  const toggleIntercept = async (nextEnabled: boolean, nextAllRes = store.interceptAllResources) => {
    setInterceptState(nextEnabled, nextAllRes);
    if (bridge) {
      await bridge.setIntercept({
        enabled: nextEnabled,
        allResources: nextAllRes,
        scopeHosts: store.scopeHosts,
      });
    }
  };

  const resolveHead = async (action: "forward" | "drop") => {
    if (!headIntercept) return;
    const editedHeaders = parseHeaderLines(headDraftText);
    if (bridge) {
      await bridge.resolveIntercept({
        requestId: headIntercept.requestId,
        action,
        headers: editedHeaders,
      });
    }
    pushEventLog(
      "Proxy",
      action === "drop" ? "warn" : "info",
      `${action === "drop" ? "Dropped" : "Forwarded"} ${headIntercept.method} ${headIntercept.url}`,
    );
    removeInterceptRequest(headIntercept.requestId);
  };

  const forwardAll = async () => {
    if (bridge) {
      await bridge.forwardAllIntercepts();
    }
    clearInterceptQueue();
    pushEventLog("Proxy", "info", "Forwarded all queued intercepted requests.");
  };

  const syncMatchReplace = async (rules: DesktopMatchReplaceRule[]) => {
    setMatchReplaceRules(rules);
    if (bridge) {
      await bridge.setMatchReplaceRules(rules);
    }
  };

  const handleAddRule = async () => {
    if (mrPhase === "url" && !mrMatch.trim()) return;
    if (mrPhase !== "url" && !mrHeader.trim() && !mrMatch.trim()) return;
    const nextRule: DesktopMatchReplaceRule = {
      id: `mr-${Date.now()}`,
      enabled: true,
      phase: mrPhase,
      headerName: mrPhase === "url" ? undefined : mrHeader.trim(),
      match: mrMatch,
      replace: mrReplace,
      isRegex: mrRegex,
    };
    const next = [...store.matchReplaceRules, nextRule];
    await syncMatchReplace(next);
    setMrMatch("");
    setMrReplace("");
    pushEventLog("Proxy", "info", `Added Match & Replace (${mrPhase}) rule.`);
  };

  const filteredHistory = useMemo(() => {
    const q = search.trim().toLowerCase();
    return history.filter((h) => {
      if ((onlyScope || store.excludeOutOfScope) && !isHostInScope(h.host, store.scopeHosts)) {
        return false;
      }
      if (statusFilter === "2xx" && (h.status < 200 || h.status >= 300)) return false;
      if (statusFilter === "3xx" && (h.status < 300 || h.status >= 400)) return false;
      if (statusFilter === "4xx5xx" && h.status < 400) return false;
      if (!q) return true;
      return (
        h.url.toLowerCase().includes(q) ||
        h.method.toLowerCase().includes(q) ||
        String(h.status).includes(q) ||
        h.mimeType.toLowerCase().includes(q)
      );
    });
  }, [history, search, statusFilter, onlyScope, store.excludeOutOfScope, store.scopeHosts]);

  const selectedHistory =
    filteredHistory.find((h) => h.id === selectedHistoryId) ?? filteredHistory[0] ?? null;

  const setSubTab = (sub: ProxySubTabId) => setInspectorNavigation("proxy", sub);

  return (
    <div className="space-y-4">
      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 pb-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: "intercept" as const, label: `Intercept (${store.interceptQueue.length})` },
            { id: "history" as const, label: `HTTP History (${filteredHistory.length})` },
            { id: "websockets" as const, label: `WebSockets (${store.wsHistory.length})` },
            { id: "rules" as const, label: `Match & Replace (${store.matchReplaceRules.length})` },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setSubTab(item.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                subTab === item.id
                  ? "bg-rose-600/20 text-rose-200 border border-rose-500/40"
                  : "text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-zinc-900"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => toggleIntercept(!store.interceptEnabled)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition ${
              store.interceptEnabled
                ? "bg-rose-600 text-white border-rose-500 shadow-sm shadow-rose-900/40"
                : "bg-zinc-900 text-zinc-300 border-zinc-700 hover:border-zinc-500"
            }`}
          >
            {store.interceptEnabled ? (
              <>
                <PauseCircle className="w-3.5 h-3.5" /> Intercept ON
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" /> Intercept OFF
              </>
            )}
          </button>
        </div>
      </div>

      {/* 1. INTERCEPT QUEUE */}
      {subTab === "intercept" && (
        <div className="space-y-3">
          {!bridge && (
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
              Live request interception hooks Electron&apos;s Chromium network layer. Launch the RedLoop Desktop app to pause and modify live browser tab traffic.
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!headIntercept}
                onClick={() => resolveHead("forward")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-200 text-xs font-medium disabled:opacity-40 hover:bg-emerald-600/30"
              >
                <Play className="w-3.5 h-3.5" /> Forward
              </button>
              <button
                type="button"
                disabled={!headIntercept}
                onClick={() => resolveHead("drop")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600/20 border border-rose-500/40 text-rose-200 text-xs font-medium disabled:opacity-40 hover:bg-rose-600/30"
              >
                <XCircle className="w-3.5 h-3.5" /> Drop
              </button>
              <button
                type="button"
                disabled={store.interceptQueue.length === 0}
                onClick={forwardAll}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-700 text-zinc-200 text-xs disabled:opacity-40 hover:border-zinc-500"
              >
                <FastForward className="w-3.5 h-3.5" /> Forward All ({store.interceptQueue.length})
              </button>
              {headIntercept && (
                <button
                  type="button"
                  onClick={() =>
                    sendItemToRepeater({
                      method: headIntercept.method,
                      url: headIntercept.url,
                      headers: parseHeaderLines(headDraftText),
                    })
                  }
                  className="px-2.5 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-300 hover:border-rose-500/50"
                >
                  Send to Repeater
                </button>
              )}
            </div>

            <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={store.interceptAllResources}
                onChange={(e) => toggleIntercept(store.interceptEnabled, e.target.checked)}
                className="accent-rose-500"
              />
              Intercept images/scripts/CSS too (default: pages &amp; XHR)
            </label>
          </div>

          {headIntercept ? (
            <div className="rounded-xl border border-rose-500/40 bg-zinc-900/70 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-xs text-zinc-100 break-all">
                  <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-200 mr-2">
                    {headIntercept.method}
                  </span>
                  {headIntercept.url}
                </div>
                <span className="text-[11px] text-zinc-400">
                  {headIntercept.resourceType} · queued {store.interceptQueue.length}
                </span>
              </div>

              <div>
                <div className="text-[11px] uppercase tracking-wider text-zinc-400 mb-1">
                  Request Headers (Edit freely before clicking Forward)
                </div>
                <textarea
                  value={headDraftText}
                  onChange={(e) =>
                    setHeaderDrafts((prev) => ({
                      ...prev,
                      [headIntercept.requestId]: e.target.value,
                    }))
                  }
                  rows={10}
                  spellCheck={false}
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/60"
                />
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/40 py-14 text-center text-xs text-zinc-500">
              {store.interceptEnabled
                ? "Intercept is ON. Navigate or trigger an XHR request in a browser tab to pause it here for inspection."
                : "Queue empty. Toggle 'Intercept ON' above to pause outbound page and API requests in real time."}
            </div>
          )}
        </div>
      )}

      {/* 2. HTTP HISTORY */}
      {subTab === "history" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
            <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[220px]">
              <div className="relative flex-1 min-w-[180px] max-w-sm">
                <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2.5" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter host, path, method, MIME..."
                  className="w-full rounded-lg border border-zinc-700/80 bg-zinc-950 pl-8 pr-3 py-1.5 text-xs text-zinc-100 outline-none focus:border-rose-500/60"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
                className="rounded-lg border border-zinc-700/80 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 outline-none"
              >
                <option value="all">All Status</option>
                <option value="2xx">2xx OK</option>
                <option value="3xx">3xx Redirect</option>
                <option value="4xx5xx">4xx / 5xx Error</option>
              </select>
              <label className="flex items-center gap-1.5 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={onlyScope}
                  onChange={(e) => setOnlyScope(e.target.checked)}
                  className="accent-rose-500"
                />
                In-scope only
              </label>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={filteredHistory.length === 0}
                onClick={() =>
                  triggerDownloadFile(
                    "redloop-http-history.csv",
                    exportHttpCsv(filteredHistory),
                    "text/csv;charset=utf-8",
                  )
                }
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-zinc-500 disabled:opacity-40"
              >
                <Download className="w-3.5 h-3.5" /> Export CSV
              </button>
              <button
                type="button"
                onClick={onClearHistory}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-rose-500/50"
              >
                <Trash2 className="w-3.5 h-3.5" /> Clear
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 rounded-xl border border-zinc-800/80 bg-zinc-900/50 overflow-hidden">
              <div className="max-h-[420px] overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-zinc-950 text-[11px] uppercase text-zinc-500 border-b border-zinc-800">
                    <tr>
                      <th className="py-2 px-2.5">Method</th>
                      <th className="py-2 px-2.5">Status</th>
                      <th className="py-2 px-2.5">Host &amp; Path</th>
                      <th className="py-2 px-2.5 text-right">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {filteredHistory.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-10 text-center text-zinc-500">
                          No matching HTTP traffic yet. Browse a website to populate live history.
                        </td>
                      </tr>
                    ) : (
                      filteredHistory.map((row) => (
                        <tr
                          key={row.id}
                          onClick={() => setSelectedHistoryId(row.id)}
                          className={`cursor-pointer transition ${
                            selectedHistory?.id === row.id
                              ? "bg-rose-500/15 text-zinc-100"
                              : "hover:bg-zinc-900/80 text-zinc-300"
                          }`}
                        >
                          <td className="py-2 px-2.5 font-mono font-semibold">{row.method}</td>
                          <td
                            className={`py-2 px-2.5 font-mono ${
                              row.status >= 400
                                ? "text-rose-400"
                                : row.status >= 300
                                ? "text-amber-300"
                                : "text-emerald-400"
                            }`}
                          >
                            {row.status}
                          </td>
                          <td className="py-2 px-2.5 font-mono max-w-[260px] truncate">
                            <span className="text-zinc-400">{row.host}</span>
                            <span className="text-zinc-200">{row.path}</span>
                          </td>
                          <td className="py-2 px-2.5 text-right font-mono text-zinc-400">
                            {row.durationMs}ms
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="lg:col-span-5 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-3.5 space-y-3">
              {selectedHistory ? (
                <>
                  <div className="space-y-1 border-b border-zinc-800 pb-2.5">
                    <div className="font-mono text-xs text-zinc-100 break-all">
                      {selectedHistory.method} {selectedHistory.url}
                    </div>
                    <div className="text-[11px] text-zinc-400">
                      HTTP {selectedHistory.status} · {selectedHistory.mimeType} · {selectedHistory.durationMs}ms
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() =>
                        sendItemToRepeater({
                          method: selectedHistory.method,
                          url: selectedHistory.url,
                          headers: selectedHistory.requestHeaders,
                        })
                      }
                      className="px-2.5 py-1 rounded bg-rose-600/20 border border-rose-500/40 text-[11px] text-rose-200 hover:bg-rose-600/30"
                    >
                      Send to Repeater
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        sendToComparer(
                          "A",
                          `${selectedHistory.method} ${selectedHistory.url}\n\nRequest:\n${formatHeaderLines(selectedHistory.requestHeaders)}\n\nResponse (${selectedHistory.status}):\n${formatHeaderLines(selectedHistory.responseHeaders)}`,
                        )
                      }
                      className="px-2 py-1 rounded border border-zinc-700 text-[11px] text-zinc-200 hover:border-zinc-500"
                    >
                      Compare A
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        sendToComparer(
                          "B",
                          `${selectedHistory.method} ${selectedHistory.url}\n\nRequest:\n${formatHeaderLines(selectedHistory.requestHeaders)}\n\nResponse (${selectedHistory.status}):\n${formatHeaderLines(selectedHistory.responseHeaders)}`,
                        )
                      }
                      className="px-2 py-1 rounded border border-zinc-700 text-[11px] text-zinc-200 hover:border-zinc-500"
                    >
                      Compare B
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        addOrganizerItem({
                          label: `${selectedHistory.host}${selectedHistory.path.slice(0, 40)}`,
                          method: selectedHistory.method,
                          url: selectedHistory.url,
                          status: selectedHistory.status,
                          severity: "info",
                          tags: [selectedHistory.resourceType],
                          notes: "",
                          requestHeaders: selectedHistory.requestHeaders,
                          responseHeaders: selectedHistory.responseHeaders,
                        });
                      }}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-zinc-700 text-[11px] text-zinc-200 hover:border-rose-500/50"
                    >
                      <BookmarkPlus className="w-3 h-3" /> Save
                    </button>
                    <button
                      type="button"
                      onClick={() => addScopeHost(selectedHistory.host)}
                      className="px-2 py-1 rounded border border-zinc-700 text-[11px] text-zinc-300 hover:border-rose-500/50"
                    >
                      + Scope
                    </button>
                  </div>

                  <div className="space-y-2 max-h-[260px] overflow-y-auto text-[11px] font-mono">
                    <div>
                      <div className="text-zinc-500 uppercase mb-1">Request Headers</div>
                      <pre className="rounded bg-zinc-950 p-2 text-zinc-300 whitespace-pre-wrap break-all">
                        {formatHeaderLines(selectedHistory.requestHeaders) || "(none)"}
                      </pre>
                    </div>
                    <div>
                      <div className="text-zinc-500 uppercase mb-1">Response Headers</div>
                      <pre className="rounded bg-zinc-950 p-2 text-zinc-300 whitespace-pre-wrap break-all">
                        {formatHeaderLines(selectedHistory.responseHeaders) || "(none)"}
                      </pre>
                    </div>
                  </div>
                </>
              ) : (
                <div className="py-16 text-center text-xs text-zinc-500">
                  Click any HTTP entry to inspect sanitized request/response headers or send it to Repeater, Comparer, or Organizer.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 3. WEBSOCKETS */}
      {subTab === "websockets" && (
        <div className="space-y-3">
          <div className="flex items-center justify-between rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3 text-xs">
            <div className="flex items-center gap-2 text-zinc-200">
              <Wifi className="w-4 h-4 text-rose-400" />
              WebSocket Handshake &amp; Connection History ({store.wsHistory.length})
            </div>
            <button
              type="button"
              onClick={clearWsHistory}
              className="px-2.5 py-1 rounded border border-zinc-700 text-zinc-300 hover:border-rose-500/50"
            >
              Clear
            </button>
          </div>

          <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 max-h-[420px] overflow-y-auto divide-y divide-zinc-800/60">
            {store.wsHistory.length === 0 ? (
              <div className="py-12 text-center text-xs text-zinc-500">
                No WebSocket (`ws://` / `wss://`) connections captured yet. Open a real-time web app in a browser tab to log handshakes.
              </div>
            ) : (
              store.wsHistory.map((ws) => (
                <div key={ws.id} className="p-3 space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2 font-mono">
                    <span className="text-rose-300 font-medium break-all">{ws.url}</span>
                    <span className="text-[11px] text-zinc-500 shrink-0">
                      {ws.phase} · {new Date(ws.ts).toLocaleTimeString()}
                    </span>
                  </div>
                  <pre className="rounded bg-zinc-950 p-2 font-mono text-[11px] text-zinc-400 whitespace-pre-wrap break-all">
                    {formatHeaderLines(ws.headers)}
                  </pre>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* 4. MATCH & REPLACE */}
      {subTab === "rules" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-4 space-y-3">
            <div className="text-xs font-semibold text-zinc-100">
              Add Live Proxy Match &amp; Replace Rule
            </div>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-2 text-xs">
              <select
                value={mrPhase}
                onChange={(e) => setMrPhase(e.target.value as DesktopMatchReplaceRule["phase"])}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-zinc-200"
              >
                <option value="request-header">Request Header</option>
                <option value="response-header">Response Header</option>
                <option value="url">URL Rewrite</option>
              </select>
              {mrPhase !== "url" && (
                <input
                  type="text"
                  value={mrHeader}
                  onChange={(e) => setMrHeader(e.target.value)}
                  placeholder="Header Name"
                  className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-zinc-100 font-mono"
                />
              )}
              <input
                type="text"
                value={mrMatch}
                onChange={(e) => setMrMatch(e.target.value)}
                placeholder={mrPhase === "url" ? "Match URL substring/regex" : "Match value (blank = set/overwrite)"}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-zinc-100 font-mono"
              />
              <input
                type="text"
                value={mrReplace}
                onChange={(e) => setMrReplace(e.target.value)}
                placeholder="Replacement (blank removes header)"
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-zinc-100 font-mono"
              />
              <div className="flex items-center justify-between gap-2">
                <label className="flex items-center gap-1.5 text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={mrRegex}
                    onChange={(e) => setMrRegex(e.target.checked)}
                    className="accent-rose-500"
                  />
                  Regex
                </label>
                <button
                  type="button"
                  onClick={handleAddRule}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600/20 border border-rose-500/40 text-rose-200 hover:bg-rose-600/30"
                >
                  <Plus className="w-3.5 h-3.5" /> Add
                </button>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 divide-y divide-zinc-800/60">
            {store.matchReplaceRules.map((rule) => (
              <div
                key={rule.id}
                className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={() =>
                      syncMatchReplace(
                        store.matchReplaceRules.map((r) =>
                          r.id === rule.id ? { ...r, enabled: !r.enabled } : r,
                        ),
                      )
                    }
                    className="accent-rose-500"
                  />
                  <div className="font-mono min-w-0">
                    <span className="text-rose-300 mr-2">[{rule.phase}]</span>
                    {rule.headerName && <span className="text-zinc-200 mr-2">{rule.headerName}</span>}
                    <span className="text-zinc-400">
                      {rule.match ? `"${rule.match}"` : "(always)"} → &quot;{rule.replace}&quot;
                    </span>
                    {rule.isRegex && (
                      <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-400">
                        regex
                      </span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    syncMatchReplace(store.matchReplaceRules.filter((r) => r.id !== rule.id))
                  }
                  className="text-zinc-500 hover:text-rose-300"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function PassiveAuditTab({ store }: { store: InspectorStoreState }) {
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return store.passiveIssues.filter((iss) => {
      if (sevFilter !== "all" && iss.severity !== sevFilter) return false;
      if (!q) return true;
      return (
        iss.title.toLowerCase().includes(q) ||
        iss.host.toLowerCase().includes(q) ||
        iss.category.toLowerCase().includes(q) ||
        iss.url.toLowerCase().includes(q)
      );
    });
  }, [store.passiveIssues, sevFilter, search]);

  const selected = filtered.find((i) => i.id === selectedId) ?? filtered[0] ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
        <div className="flex flex-wrap items-center gap-2 flex-1">
          <div className="relative min-w-[200px] flex-1 max-w-sm">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search findings, hosts, categories..."
              className="w-full rounded-lg border border-zinc-700/80 bg-zinc-950 pl-8 pr-3 py-1.5 text-xs text-zinc-100 outline-none focus:border-rose-500/60"
            />
          </div>
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="rounded-lg border border-zinc-700/80 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 outline-none"
          >
            <option value="all">All Severities ({store.passiveIssues.length})</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={() =>
              triggerDownloadFile("redloop-passive-audit.md", exportAuditMarkdown(filtered))
            }
            className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-zinc-500 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" /> Export Markdown
          </button>
          <button
            type="button"
            onClick={clearPassiveIssues}
            className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-rose-500/50"
          >
            <Trash2 className="w-3.5 h-3.5" /> Clear
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-xl border border-zinc-800/80 bg-zinc-900/50 max-h-[430px] overflow-y-auto divide-y divide-zinc-800/60">
          {filtered.length === 0 ? (
            <div className="py-14 text-center text-xs text-zinc-500 flex flex-col items-center gap-2">
              <ShieldCheck className="w-6 h-6 text-zinc-600" />
              No passive security issues logged matching this filter.
            </div>
          ) : (
            filtered.map((iss) => (
              <button
                key={iss.id}
                type="button"
                onClick={() => setSelectedId(iss.id)}
                className={`w-full text-left p-3 space-y-1 transition ${
                  selected?.id === iss.id ? "bg-rose-500/15" : "hover:bg-zinc-900/80"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className={`text-[10px] uppercase px-1.5 py-0.5 rounded border ${SEV_STYLE[iss.severity]}`}>
                      {iss.severity}
                    </span>
                    <span className="text-xs font-medium text-zinc-100 truncate">{iss.title}</span>
                  </div>
                  <span className="text-[10px] text-zinc-500 shrink-0">{iss.category}</span>
                </div>
                <div className="font-mono text-[11px] text-zinc-400 truncate">
                  {iss.method} {iss.url}
                </div>
              </button>
            ))
          )}
        </div>

        <div className="lg:col-span-5 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
          {selected ? (
            <>
              <div className="flex items-start justify-between gap-2 border-b border-zinc-800 pb-3">
                <div className="space-y-1">
                  <span className={`inline-block text-[10px] uppercase px-1.5 py-0.5 rounded border ${SEV_STYLE[selected.severity]}`}>
                    {selected.severity} · {selected.category}
                  </span>
                  <h4 className="text-sm font-semibold text-zinc-100">{selected.title}</h4>
                  <div className="font-mono text-[11px] text-zinc-400 break-all">
                    {selected.method} {selected.url}
                  </div>
                </div>
              </div>

              <div className="space-y-2.5 text-xs">
                <div>
                  <div className="text-[11px] uppercase text-zinc-500 mb-0.5">Observation</div>
                  <p className="text-zinc-300 leading-relaxed">{selected.detail}</p>
                </div>
                {selected.evidence && (
                  <div>
                    <div className="text-[11px] uppercase text-zinc-500 mb-0.5">Matched Evidence</div>
                    <pre className="rounded bg-zinc-950 p-2 font-mono text-[11px] text-amber-200 whitespace-pre-wrap break-all">
                      {selected.evidence}
                    </pre>
                  </div>
                )}
                <div>
                  <div className="text-[11px] uppercase text-zinc-500 mb-0.5">Remediation</div>
                  <p className="text-emerald-300/90 leading-relaxed">{selected.remediation}</p>
                </div>
              </div>

              <div className="pt-2 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => sendItemToRepeater({ method: selected.method, url: selected.url })}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600/20 border border-rose-500/40 text-xs text-rose-200 hover:bg-rose-600/30"
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> Replay in Repeater
                </button>
              </div>
            </>
          ) : (
            <div className="py-16 text-center text-xs text-zinc-500">
              Select an issue on the left to inspect evidence and remediation guidance.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
