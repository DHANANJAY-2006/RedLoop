"use client";

import { useMemo, useState } from "react";
import { clearHttpHistory, useHttpHistory } from "@/lib/findingsStore";
import { API_BASE } from "@/lib/useCampaign";
import type { AppView } from "./HomeShowcase";

export type InspectorTab =
  | "history"
  | "sitemap"
  | "repeater"
  | "decoder"
  | "comparer"
  | "sequencer";

type RepeatResponse = {
  request: { method: string; url: string; headers: Record<string, string> };
  response: {
    status: number;
    reason: string;
    finalUrl: string;
    elapsedMs: number;
    bytes: number;
    headers: Record<string, string>;
    body: string;
    truncated: boolean;
    notes: { severity: string; title: string }[];
  };
};

type EntropyResult = {
  sampleCount: number;
  uniqueCount: number;
  duplicates: number;
  minLength: number;
  maxLength: number;
  avgLength: number;
  varyingPositions: number;
  shannonBitsPerChar: number;
  effectiveBits: number;
  bitOnesPct: number;
  charset: {
    lowercase: boolean;
    uppercase: boolean;
    digits: boolean;
    symbols: boolean;
    uniqueChars: number;
  };
  rating: "Weak" | "Moderate" | "Strong";
  summary: string;
  topChars: { char: string; count: number; pct: number }[];
};

const TABS: { id: InspectorTab; label: string }[] = [
  { id: "history", label: "HTTP History" },
  { id: "sitemap", label: "Site Map" },
  { id: "repeater", label: "Repeater" },
  { id: "decoder", label: "Decoder" },
  { id: "comparer", label: "Comparer" },
  { id: "sequencer", label: "Token Analyzer" },
];

const STATUS_STYLE = (code: number) => {
  if (code >= 500) return "text-rose-400";
  if (code >= 400) return "text-amber-300";
  if (code >= 300) return "text-sky-300";
  return "text-emerald-400";
};

function parseHeaderLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function formatHeadersText(hdrs: Record<string, string>): string {
  return Object.entries(hdrs)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

function computeLineDiff(aText: string, bText: string) {
  const aLines = aText.split("\n");
  const bLines = bText.split("\n");
  const maxLen = Math.max(aLines.length, bLines.length);
  const rows: { lineNo: number; kind: "same" | "changed" | "added" | "removed"; left: string; right: string }[] = [];
  let diffs = 0;
  for (let i = 0; i < maxLen; i++) {
    const l = aLines[i];
    const r = bLines[i];
    if (l === r) {
      rows.push({ lineNo: i + 1, kind: "same", left: l ?? "", right: r ?? "" });
    } else if (l === undefined) {
      diffs++;
      rows.push({ lineNo: i + 1, kind: "added", left: "", right: r ?? "" });
    } else if (r === undefined) {
      diffs++;
      rows.push({ lineNo: i + 1, kind: "removed", left: l ?? "", right: "" });
    } else {
      diffs++;
      rows.push({ lineNo: i + 1, kind: "changed", left: l, right: r });
    }
  }
  return { rows, diffs };
}

export function WebInspector({
  initialTab = "history",
  initialTarget = "",
  onOpenTool,
}: {
  initialTab?: InspectorTab;
  initialTarget?: string;
  onOpenTool?: (view: AppView, opts?: { subMode?: string | null; target?: string }) => void;
}) {
  const history = useHttpHistory();
  const [activeTab, setActiveTab] = useState<InspectorTab>(initialTab);

  // HTTP History state
  const [historyFilter, setHistoryFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "2xx" | "3xx" | "4xx5xx">("all");
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);

  // Site Map state
  const [selectedHost, setSelectedHost] = useState<string | null>(null);

  // Repeater state
  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState(initialTarget || "https://example.com");
  const [repHeaders, setRepHeaders] = useState("Accept: application/json, text/html\nUser-Agent: RedLoop-Repeater/1.0");
  const [repBody, setRepBody] = useState("");
  const [repFollow, setRepFollow] = useState(false);
  const [repLoading, setRepLoading] = useState(false);
  const [repError, setRepError] = useState<string | null>(null);
  const [repResult, setRepResult] = useState<RepeatResponse | null>(null);
  const [repRespView, setRepRespView] = useState<"body" | "headers">("body");

  // Decoder state
  const [decInput, setDecInput] = useState("");
  const [decOutput, setDecOutput] = useState("");
  const [decError, setDecError] = useState<string | null>(null);

  // Comparer state
  const [compA, setCompA] = useState("");
  const [compB, setCompB] = useState("");

  // Token Analyzer state
  const [seqTokens, setSeqTokens] = useState("");
  const [seqLoading, setSeqLoading] = useState(false);
  const [seqError, setSeqError] = useState<string | null>(null);
  const [seqResult, setSeqResult] = useState<EntropyResult | null>(null);

  const filteredHistory = useMemo(() => {
    const q = historyFilter.trim().toLowerCase();
    return history.filter((item) => {
      if (statusFilter === "2xx" && (item.status < 200 || item.status >= 300)) return false;
      if (statusFilter === "3xx" && (item.status < 300 || item.status >= 400)) return false;
      if (statusFilter === "4xx5xx" && item.status < 400) return false;
      if (q) {
        const hay = `${item.method} ${item.url} ${item.mimeType} ${item.status}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [history, historyFilter, statusFilter]);

  const selectedHistoryItem = useMemo(
    () =>
      filteredHistory.find((h) => h.id === selectedHistoryId) ??
      filteredHistory[0] ??
      null,
    [filteredHistory, selectedHistoryId],
  );

  // Site Map aggregation from observed HTTP History
  const siteMapByHost = useMemo(() => {
    const map = new Map<
      string,
      {
        host: string;
        scheme: string;
        endpoints: Map<string, { method: string; path: string; statuses: number[]; count: number }>;
        issues: Set<string>;
      }
    >();

    for (const item of history) {
      if (!item.host) continue;
      let entry = map.get(item.host);
      if (!entry) {
        const scheme = item.url.startsWith("https://") ? "https" : "http";
        entry = { host: item.host, scheme, endpoints: new Map(), issues: new Set() };
        map.set(item.host, entry);
      }
      const key = `${item.method} ${item.path.split("?")[0]}`;
      const ep = entry.endpoints.get(key) ?? {
        method: item.method,
        path: item.path.split("?")[0] || "/",
        statuses: [],
        count: 0,
      };
      ep.count += 1;
      if (!ep.statuses.includes(item.status)) ep.statuses.push(item.status);
      entry.endpoints.set(key, ep);

      // Passive posture checks from mainFrame / document responses
      if (item.resourceType === "mainFrame") {
        const lowerHdrs = Object.fromEntries(
          Object.entries(item.responseHeaders).map(([k, v]) => [k.toLowerCase(), v]),
        );
        if (item.url.startsWith("https://") && !lowerHdrs["strict-transport-security"]) {
          entry.issues.add("Missing HSTS header");
        }
        if (!lowerHdrs["content-security-policy"]) {
          entry.issues.add("Missing Content-Security-Policy");
        }
        if (!lowerHdrs["x-frame-options"]) {
          entry.issues.add("Missing X-Frame-Options");
        }
        if (lowerHdrs["access-control-allow-origin"] === "*") {
          entry.issues.add("Wildcard CORS (*)");
        }
        if (lowerHdrs["server"]) {
          entry.issues.add(`Server header exposed (${lowerHdrs["server"]})`);
        }
      }
    }

    return Array.from(map.values()).map((e) => ({
      host: e.host,
      scheme: e.scheme,
      endpoints: Array.from(e.endpoints.values()),
      issues: Array.from(e.issues),
    }));
  }, [history]);

  const activeHostNode = useMemo(
    () => siteMapByHost.find((h) => h.host === selectedHost) ?? siteMapByHost[0] ?? null,
    [siteMapByHost, selectedHost],
  );

  const sendToRepeater = (item: { method: string; url: string; requestHeaders?: Record<string, string> }) => {
    setRepMethod(item.method || "GET");
    setRepUrl(item.url);
    if (item.requestHeaders && Object.keys(item.requestHeaders).length > 0) {
      setRepHeaders(formatHeadersText(item.requestHeaders));
    }
    setActiveTab("repeater");
  };

  const runRepeater = async () => {
    if (!repUrl.trim() || repLoading) return;
    setRepLoading(true);
    setRepError(null);
    try {
      const res = await fetch(`${API_BASE}/api/inspector/repeat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: repMethod,
          url: repUrl.trim(),
          headers: parseHeaderLines(repHeaders),
          body: repBody,
          follow_redirects: repFollow,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setRepError(data?.detail ?? `Request failed (${res.status})`);
        return;
      }
      setRepResult(data as RepeatResponse);
    } catch (err) {
      setRepError(err instanceof Error ? err.message : "Network error");
    } finally {
      setRepLoading(false);
    }
  };

  const runDecoder = async (op: string) => {
    setDecError(null);
    const val = decInput;
    try {
      if (op === "b64_enc") {
        setDecOutput(btoa(unescape(encodeURIComponent(val))));
      } else if (op === "b64_dec") {
        const norm = val.trim().replace(/-/g, "+").replace(/_/g, "/");
        const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
        setDecOutput(decodeURIComponent(escape(atob(padded))));
      } else if (op === "url_enc") {
        setDecOutput(encodeURIComponent(val));
      } else if (op === "url_dec") {
        setDecOutput(decodeURIComponent(val));
      } else if (op === "html_enc") {
        setDecOutput(
          val
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;"),
        );
      } else if (op === "html_dec") {
        const el = document.createElement("textarea");
        el.innerHTML = val;
        setDecOutput(el.value);
      } else if (op === "hex_enc") {
        const bytes = new TextEncoder().encode(val);
        setDecOutput(Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join(""));
      } else if (op === "hex_dec") {
        const clean = val.replace(/[^0-9a-fA-F]/g, "");
        if (clean.length % 2 !== 0) throw new Error("Hex string must have even length.");
        const bytes = new Uint8Array(clean.match(/.{1,2}/g)?.map((h) => parseInt(h, 16)) ?? []);
        setDecOutput(new TextDecoder().decode(bytes));
      } else if (op === "jwt_dec") {
        const segs = val.trim().split(".");
        if (segs.length < 2) throw new Error("Expected a 3-part JWT (header.payload.sig).");
        const decSeg = (s: string) => {
          const n = s.replace(/-/g, "+").replace(/_/g, "/");
          return JSON.parse(decodeURIComponent(escape(atob(n + "=".repeat((4 - (n.length % 4)) % 4)))));
        };
        setDecOutput(
          JSON.stringify({ header: decSeg(segs[0]), payload: decSeg(segs[1]), signature: segs[2] ?? "" }, null, 2),
        );
      } else if (op === "json_fmt") {
        setDecOutput(JSON.stringify(JSON.parse(val), null, 2));
      } else if (op === "sha256") {
        const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(val));
        setDecOutput(Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join(""));
      }
    } catch (err) {
      setDecError(err instanceof Error ? err.message : "Transform failed");
    }
  };

  const diffResult = useMemo(() => computeLineDiff(compA, compB), [compA, compB]);

  const runSequencer = async () => {
    const tokens = seqTokens
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    if (tokens.length < 2) {
      setSeqError("Enter at least 2 sample tokens (one per line).");
      return;
    }
    setSeqLoading(true);
    setSeqError(null);
    try {
      const res = await fetch(`${API_BASE}/api/inspector/entropy`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tokens }),
      });
      const data = await res.json();
      if (!res.ok) {
        setSeqError(data?.detail ?? `Analysis failed (${res.status})`);
        return;
      }
      setSeqResult(data as EntropyResult);
    } catch (err) {
      setSeqError(err instanceof Error ? err.message : "Network error");
    } finally {
      setSeqLoading(false);
    }
  };

  const exportHistoryNdjson = () => {
    if (history.length === 0) return;
    const ndjson = history
      .map((h) =>
        JSON.stringify({
          ts: h.ts,
          method: h.method,
          url: h.url,
          path: h.path,
          status: h.status,
          mimeType: h.mimeType,
          durationMs: h.durationMs,
        }),
      )
      .join("\n");
    const blob = new Blob([ndjson], { type: "application/x-ndjson" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "redloop-http-history.jsonl";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="w-full space-y-4 pb-10 pl-fade-rise">
      {/* Header & Sub-Tool Tabs */}
      <section className="rounded-xl border border-zinc-800/90 bg-zinc-950/75 p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-red-500/40 bg-red-500/10 px-2.5 py-0.5 text-[10px] font-mono uppercase tracking-widest text-red-300">
            <span className="h-1.5 w-1.5 rounded-full bg-red-500" />
            Web Proxy &amp; Inspector Suite
          </div>
          <h1 className="text-lg md:text-xl font-semibold text-zinc-100 mt-1">
            HTTP History, Site Map, Repeater, Decoder, Comparer &amp; Token Analyzer
          </h1>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setActiveTab(t.id)}
              className={[
                "px-3 py-1.5 rounded-lg text-xs font-mono border transition-colors",
                activeTab === t.id
                  ? "border-red-500/60 bg-red-500/20 text-red-200"
                  : "border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:text-zinc-200",
              ].join(" ")}
            >
              {t.label}
              {t.id === "history" && history.length > 0 && (
                <span className="ml-1.5 text-[10px] text-zinc-400">({history.length})</span>
              )}
            </button>
          ))}
        </div>
      </section>

      {/* ==================== 1. HTTP HISTORY ==================== */}
      {activeTab === "history" && (
        <section className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={historyFilter}
              onChange={(e) => setHistoryFilter(e.target.value)}
              placeholder="Filter by host, path, method, or MIME type..."
              className="flex-1 min-w-[220px] h-9 rounded-lg border border-zinc-800 bg-zinc-950/90 px-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500/60"
            />
            {(["all", "2xx", "3xx", "4xx5xx"] as const).map((sf) => (
              <button
                key={sf}
                type="button"
                onClick={() => setStatusFilter(sf)}
                className={`px-2.5 h-9 rounded-lg text-[11px] font-mono border ${
                  statusFilter === sf
                    ? "border-red-500/50 bg-red-500/15 text-red-200"
                    : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {sf === "all" ? "All Status" : sf === "4xx5xx" ? "4xx / 5xx" : sf}
              </button>
            ))}
            <button
              type="button"
              onClick={exportHistoryNdjson}
              disabled={history.length === 0}
              className="px-3 h-9 rounded-lg border border-zinc-700 text-xs font-mono text-zinc-200 disabled:opacity-40 hover:border-red-500/50"
            >
              Export JSONL
            </button>
            <button
              type="button"
              onClick={clearHttpHistory}
              disabled={history.length === 0}
              className="px-3 h-9 rounded-lg border border-zinc-800 text-xs font-mono text-zinc-400 disabled:opacity-40 hover:text-rose-300"
            >
              Clear
            </button>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 overflow-hidden">
            <div className="max-h-72 overflow-y-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="sticky top-0 bg-zinc-900/95 text-[10px] uppercase text-zinc-500 border-b border-zinc-800">
                  <tr>
                    <th className="py-2 px-3">Method</th>
                    <th className="py-2 px-3">Host</th>
                    <th className="py-2 px-3">Path</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Type</th>
                    <th className="py-2 px-3 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-900">
                  {filteredHistory.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-zinc-500">
                        Browse any website in a RedLoop tab to automatically populate live HTTP History.
                      </td>
                    </tr>
                  ) : (
                    filteredHistory.map((item) => {
                      const active = selectedHistoryItem?.id === item.id;
                      return (
                        <tr
                          key={item.id}
                          onClick={() => setSelectedHistoryId(item.id)}
                          className={`cursor-pointer transition-colors ${
                            active ? "bg-red-500/15" : "hover:bg-white/[0.03]"
                          }`}
                        >
                          <td className="py-1.5 px-3 text-zinc-200 font-semibold">{item.method}</td>
                          <td className="py-1.5 px-3 text-zinc-300 truncate max-w-[180px]">{item.host}</td>
                          <td className="py-1.5 px-3 text-zinc-400 truncate max-w-[280px]">{item.path}</td>
                          <td className={`py-1.5 px-3 font-semibold ${STATUS_STYLE(item.status)}`}>{item.status}</td>
                          <td className="py-1.5 px-3 text-zinc-500 truncate max-w-[140px]">{item.mimeType}</td>
                          <td className="py-1.5 px-3 text-right text-zinc-500">{item.durationMs}ms</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {selectedHistoryItem && (
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2">
                <div className="text-xs font-mono text-zinc-200 truncate max-w-2xl">
                  <span className="text-red-400 mr-2">{selectedHistoryItem.method}</span>
                  {selectedHistoryItem.url}
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => sendToRepeater(selectedHistoryItem)}
                    className="px-3 py-1 rounded-lg bg-red-600/20 border border-red-500/40 text-red-200 text-[11px] font-mono hover:bg-red-600/30"
                  >
                    Send to Repeater →
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCompA(formatHeadersText(selectedHistoryItem.responseHeaders));
                      setActiveTab("comparer");
                    }}
                    className="px-2.5 py-1 rounded-lg border border-zinc-700 text-zinc-300 text-[11px] font-mono hover:border-red-500/40"
                  >
                    Compare A
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCompB(formatHeadersText(selectedHistoryItem.responseHeaders));
                      setActiveTab("comparer");
                    }}
                    className="px-2.5 py-1 rounded-lg border border-zinc-700 text-zinc-300 text-[11px] font-mono hover:border-red-500/40"
                  >
                    Compare B
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
                <div className="rounded-lg border border-zinc-800/80 bg-zinc-900/50 p-3 space-y-1">
                  <div className="text-[10px] uppercase text-zinc-500">Request Headers</div>
                  <pre className="whitespace-pre-wrap text-zinc-300 max-h-52 overflow-y-auto">
                    {formatHeadersText(selectedHistoryItem.requestHeaders) || "(none captured)"}
                  </pre>
                </div>
                <div className="rounded-lg border border-zinc-800/80 bg-zinc-900/50 p-3 space-y-1">
                  <div className="text-[10px] uppercase text-zinc-500">Response Headers</div>
                  <pre className="whitespace-pre-wrap text-zinc-300 max-h-52 overflow-y-auto">
                    {formatHeadersText(selectedHistoryItem.responseHeaders) || "(none captured)"}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* ==================== 2. TARGET SITE MAP ==================== */}
      {activeTab === "sitemap" && (
        <section className="grid grid-cols-1 md:grid-cols-12 gap-4">
          <div className="md:col-span-4 rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-2 max-h-[500px] overflow-y-auto">
            <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 px-1">
              Observed Hosts ({siteMapByHost.length})
            </div>
            {siteMapByHost.length === 0 ? (
              <div className="text-xs text-zinc-500 p-3">
                Visit any target website in RedLoop tabs to map its endpoints and passive security posture here.
              </div>
            ) : (
              siteMapByHost.map((h) => (
                <button
                  key={h.host}
                  type="button"
                  onClick={() => setSelectedHost(h.host)}
                  className={`w-full text-left px-3 py-2 rounded-lg border text-xs transition-colors ${
                    activeHostNode?.host === h.host
                      ? "border-red-500/50 bg-red-500/15 text-zinc-100"
                      : "border-zinc-800/70 hover:bg-white/[0.03] text-zinc-300"
                  }`}
                >
                  <div className="font-mono font-medium truncate">{h.host}</div>
                  <div className="text-[10px] text-zinc-500">
                    {h.endpoints.length} endpoints · {h.issues.length} passive notes
                  </div>
                </button>
              ))
            )}
          </div>

          <div className="md:col-span-8 rounded-xl border border-zinc-800 bg-zinc-950/80 p-4 space-y-4">
            {!activeHostNode ? (
              <div className="text-xs text-zinc-500 py-12 text-center">
                Select an observed host on the left to inspect its mapped routes and passive header issues.
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
                  <div>
                    <div className="font-mono text-sm font-semibold text-zinc-100">
                      {activeHostNode.scheme}://{activeHostNode.host}
                    </div>
                    <div className="text-[11px] text-zinc-400">
                      {activeHostNode.endpoints.length} discovered endpoint(s)
                    </div>
                  </div>
                  {onOpenTool && (
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          onOpenTool("shield", {
                            subMode: "url",
                            target: `${activeHostNode.scheme}://${activeHostNode.host}`,
                          })
                        }
                        className="px-3 py-1.5 rounded-lg bg-red-600/20 border border-red-500/40 text-[11px] font-mono text-red-200 hover:bg-red-600/30"
                      >
                        Probe in AppSec Scanner →
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          onOpenTool("gold", {
                            subMode: "url",
                            target: `${activeHostNode.scheme}://${activeHostNode.host}`,
                          })
                        }
                        className="px-3 py-1.5 rounded-lg border border-zinc-700 text-[11px] font-mono text-zinc-200 hover:border-red-500/40"
                      >
                        Crawl in Traffic Analyzer →
                      </button>
                    </div>
                  )}
                </div>

                {activeHostNode.issues.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[10px] font-mono uppercase text-zinc-500">
                      Passive Posture Notes
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {activeHostNode.issues.map((iss) => (
                        <span
                          key={iss}
                          className="px-2 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-[11px] font-mono text-amber-200"
                        >
                          {iss}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="space-y-1 max-h-72 overflow-y-auto">
                  <div className="text-[10px] font-mono uppercase text-zinc-500 mb-1">
                    Discovered Endpoints
                  </div>
                  {activeHostNode.endpoints.map((ep) => (
                    <div
                      key={`${ep.method}-${ep.path}`}
                      className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg border border-zinc-800/70 bg-zinc-900/40 text-xs font-mono"
                    >
                      <div className="truncate">
                        <span className="text-red-400 mr-2">{ep.method}</span>
                        <span className="text-zinc-200">{ep.path}</span>
                      </div>
                      <div className="flex items-center gap-3 flex-shrink-0">
                        <span className="text-zinc-500 text-[10px]">
                          [{ep.statuses.join(", ")}] ×{ep.count}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            sendToRepeater({
                              method: ep.method,
                              url: `${activeHostNode.scheme}://${activeHostNode.host}${ep.path}`,
                            })
                          }
                          className="text-[10px] text-red-400 hover:underline"
                        >
                          Repeat
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </section>
      )}

      {/* ==================== 3. REPEATER ==================== */}
      {activeTab === "repeater" && (
        <section className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <select
              value={repMethod}
              onChange={(e) => setRepMethod(e.target.value)}
              className="h-10 rounded-lg border border-zinc-800 bg-zinc-950 px-3 text-xs font-mono text-zinc-100"
            >
              {["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <input
              value={repUrl}
              onChange={(e) => setRepUrl(e.target.value)}
              placeholder="https://example.com/api/v1/status"
              className="flex-1 min-w-[240px] h-10 rounded-lg border border-zinc-800 bg-zinc-950 px-3 text-xs font-mono text-zinc-100 focus:outline-none focus:border-red-500/70"
            />
            <label className="inline-flex items-center gap-1.5 px-3 h-10 rounded-lg border border-zinc-800 bg-zinc-950 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={repFollow}
                onChange={(e) => setRepFollow(e.target.checked)}
                className="accent-red-500"
              />
              <span>Follow Redirects</span>
            </label>
            <button
              type="button"
              onClick={runRepeater}
              disabled={repLoading || !repUrl.trim()}
              className="px-5 h-10 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-45 text-xs font-semibold text-white"
            >
              {repLoading ? "Sending..." : "Send →"}
            </button>
          </div>

          {repError && (
            <div className="rounded-lg border border-rose-900 bg-rose-950/40 px-3 py-2 text-xs text-rose-300">
              {repError}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {/* Request Editor */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-3">
              <div className="text-[10px] font-mono uppercase text-zinc-500">Request Headers</div>
              <textarea
                value={repHeaders}
                onChange={(e) => setRepHeaders(e.target.value)}
                rows={6}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-2.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-red-500/50"
              />
              <div className="text-[10px] font-mono uppercase text-zinc-500">Request Body</div>
              <textarea
                value={repBody}
                onChange={(e) => setRepBody(e.target.value)}
                rows={6}
                placeholder='{"key": "value"}'
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-2.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-red-500/50"
              />
            </div>

            {/* Response Viewer */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-3">
              {!repResult ? (
                <div className="h-64 flex items-center justify-center text-xs font-mono text-zinc-500">
                  Click Send to inspect live HTTP response headers, body, and timing.
                </div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2 text-xs font-mono">
                    <div className="flex items-center gap-3">
                      <span className={`font-semibold ${STATUS_STYLE(repResult.response.status)}`}>
                        {repResult.response.status} {repResult.response.reason}
                      </span>
                      <span className="text-zinc-500">{repResult.response.elapsedMs}ms</span>
                      <span className="text-zinc-500">{repResult.response.bytes} B</span>
                    </div>
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() => setRepRespView("body")}
                        className={`px-2 py-0.5 rounded text-[11px] ${
                          repRespView === "body" ? "bg-red-500/20 text-red-200" : "text-zinc-400"
                        }`}
                      >
                        Body
                      </button>
                      <button
                        type="button"
                        onClick={() => setRepRespView("headers")}
                        className={`px-2 py-0.5 rounded text-[11px] ${
                          repRespView === "headers" ? "bg-red-500/20 text-red-200" : "text-zinc-400"
                        }`}
                      >
                        Headers ({Object.keys(repResult.response.headers).length})
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setCompA(repResult.response.body);
                          setActiveTab("comparer");
                        }}
                        className="px-2 py-0.5 rounded border border-zinc-700 text-[10px] text-zinc-300 hover:border-red-500/40"
                      >
                        Compare A
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setCompB(repResult.response.body);
                          setActiveTab("comparer");
                        }}
                        className="px-2 py-0.5 rounded border border-zinc-700 text-[10px] text-zinc-300 hover:border-red-500/40"
                      >
                        Compare B
                      </button>
                    </div>
                  </div>

                  {repResult.response.notes.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {repResult.response.notes.map((n, idx) => (
                        <span
                          key={idx}
                          className="px-2 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-[10px] font-mono text-amber-200"
                        >
                          {n.title}
                        </span>
                      ))}
                    </div>
                  )}

                  <pre className="w-full h-72 overflow-auto rounded-lg border border-zinc-800/80 bg-zinc-900/50 p-2.5 text-[11px] font-mono text-zinc-200 whitespace-pre-wrap break-all">
                    {repRespView === "body"
                      ? repResult.response.body || "(empty body)"
                      : formatHeadersText(repResult.response.headers)}
                  </pre>
                </>
              )}
            </div>
          </div>
        </section>
      )}

      {/* ==================== 4. DECODER / ENCODER ==================== */}
      {activeTab === "decoder" && (
        <section className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-4 space-y-3">
          <div className="flex flex-wrap gap-1.5">
            {(
              [
                ["b64_enc", "Base64 Encode"],
                ["b64_dec", "Base64 Decode"],
                ["url_enc", "URL Encode"],
                ["url_dec", "URL Decode"],
                ["html_enc", "HTML Encode"],
                ["html_dec", "HTML Decode"],
                ["hex_enc", "Hex Encode"],
                ["hex_dec", "Hex Decode"],
                ["jwt_dec", "JWT Decode"],
                ["json_fmt", "JSON Pretty"],
                ["sha256", "SHA-256"],
              ] as const
            ).map(([op, label]) => (
              <button
                key={op}
                type="button"
                onClick={() => runDecoder(op)}
                className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900/70 hover:border-red-500/50 hover:bg-red-500/10 text-xs font-mono text-zinc-200 transition-colors"
              >
                {label}
              </button>
            ))}
          </div>

          {decError && (
            <div className="rounded-lg border border-rose-900 bg-rose-950/40 px-3 py-2 text-xs text-rose-300">
              {decError}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <div className="text-[10px] font-mono uppercase text-zinc-500">Input</div>
              <textarea
                value={decInput}
                onChange={(e) => setDecInput(e.target.value)}
                rows={10}
                placeholder="Paste Base64, URL-encoded string, Hex, JSON, or a JWT..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 text-xs font-mono text-zinc-100 focus:outline-none focus:border-red-500/50"
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase text-zinc-500">Output</span>
                <button
                  type="button"
                  disabled={!decOutput}
                  onClick={() => setDecInput(decOutput)}
                  className="text-[10px] font-mono text-red-400 hover:underline disabled:opacity-40"
                >
                  Use Output as Input ↑
                </button>
              </div>
              <textarea
                value={decOutput}
                readOnly
                rows={10}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 text-xs font-mono text-emerald-300 focus:outline-none"
              />
            </div>
          </div>
        </section>
      )}

      {/* ==================== 5. COMPARER ==================== */}
      {activeTab === "comparer" && (
        <section className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-1.5">
              <div className="text-[10px] font-mono uppercase text-zinc-500">Item A</div>
              <textarea
                value={compA}
                onChange={(e) => setCompA(e.target.value)}
                rows={8}
                placeholder="Paste first HTTP response, headers, or JSON..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-2.5 text-xs font-mono text-zinc-200 focus:outline-none"
              />
            </div>
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-1.5">
              <div className="text-[10px] font-mono uppercase text-zinc-500">Item B</div>
              <textarea
                value={compB}
                onChange={(e) => setCompB(e.target.value)}
                rows={8}
                placeholder="Paste second HTTP response, headers, or JSON..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-2.5 text-xs font-mono text-zinc-200 focus:outline-none"
              />
            </div>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-2">
            <div className="text-xs font-mono text-zinc-400">
              Line Diff · <span className="text-amber-300">{diffResult.diffs} differing line(s)</span>
            </div>
            <div className="max-h-72 overflow-y-auto space-y-0.5 font-mono text-[11px]">
              {diffResult.rows.map((r) => (
                <div
                  key={r.lineNo}
                  className={`grid grid-cols-2 gap-2 px-2 py-0.5 rounded ${
                    r.kind === "same"
                      ? "text-zinc-500"
                      : r.kind === "added"
                      ? "bg-emerald-500/10 text-emerald-300"
                      : r.kind === "removed"
                      ? "bg-rose-500/10 text-rose-300"
                      : "bg-amber-500/10 text-amber-200"
                  }`}
                >
                  <div className="truncate">{r.lineNo}: {r.left}</div>
                  <div className="truncate">{r.lineNo}: {r.right}</div>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* ==================== 6. TOKEN ANALYZER (SEQUENCER) ==================== */}
      {activeTab === "sequencer" && (
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 rounded-xl border border-zinc-800 bg-zinc-950/80 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase text-zinc-400">
                Sample Tokens (one per line)
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setSeqTokens("sess_1001\nsess_1002\nsess_1003\nsess_1004\nsess_1005")
                  }
                  className="text-[10px] font-mono text-amber-300 hover:underline"
                >
                  Load Weak Demo
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const samples = Array.from({ length: 8 }, () => {
                      const arr = new Uint8Array(16);
                      crypto.getRandomValues(arr);
                      return Array.from(arr)
                        .map((b) => b.toString(16).padStart(2, "0"))
                        .join("");
                    }).join("\n");
                    setSeqTokens(samples);
                  }}
                  className="text-[10px] font-mono text-emerald-300 hover:underline"
                >
                  Load CSPRNG Demo
                </button>
              </div>
            </div>

            <textarea
              value={seqTokens}
              onChange={(e) => setSeqTokens(e.target.value)}
              rows={10}
              placeholder="Paste captured session IDs, CSRF tokens, or reset tokens here..."
              className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 text-xs font-mono text-zinc-200 focus:outline-none"
            />

            {seqError && (
              <div className="rounded-lg border border-rose-900 bg-rose-950/40 px-3 py-2 text-xs text-rose-300">
                {seqError}
              </div>
            )}

            <button
              type="button"
              onClick={runSequencer}
              disabled={seqLoading || !seqTokens.trim()}
              className="w-full py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-45 text-xs font-semibold text-white"
            >
              {seqLoading ? "Analyzing..." : "Analyze Entropy →"}
            </button>
          </div>

          <div className="lg:col-span-7 rounded-xl border border-zinc-800 bg-zinc-950/80 p-4 space-y-4">
            {!seqResult ? (
              <div className="h-64 flex items-center justify-center text-xs font-mono text-zinc-500">
                Paste 2+ tokens and click Analyze Entropy to measure randomness &amp; predictability.
              </div>
            ) : (
              <>
                <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
                  <div>
                    <div className="text-sm font-semibold text-zinc-100">
                      Entropy Verdict:{" "}
                      <span
                        className={
                          seqResult.rating === "Strong"
                            ? "text-emerald-400"
                            : seqResult.rating === "Moderate"
                            ? "text-amber-300"
                            : "text-rose-400"
                        }
                      >
                        {seqResult.rating}
                      </span>
                    </div>
                    <p className="text-xs text-zinc-400 mt-0.5">{seqResult.summary}</p>
                  </div>
                  <div className="text-right font-mono">
                    <div className="text-lg font-semibold text-zinc-100">
                      {seqResult.effectiveBits} bits
                    </div>
                    <div className="text-[10px] text-zinc-500">effective entropy</div>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono">
                  <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-2.5">
                    <div className="text-[10px] text-zinc-500">Samples / Unique</div>
                    <div className="text-zinc-100 mt-0.5">
                      {seqResult.sampleCount} / {seqResult.uniqueCount}
                    </div>
                  </div>
                  <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-2.5">
                    <div className="text-[10px] text-zinc-500">Shannon / Char</div>
                    <div className="text-zinc-100 mt-0.5">{seqResult.shannonBitsPerChar}</div>
                  </div>
                  <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-2.5">
                    <div className="text-[10px] text-zinc-500">Varying Positions</div>
                    <div className="text-zinc-100 mt-0.5">
                      {seqResult.varyingPositions} / {seqResult.minLength}
                    </div>
                  </div>
                  <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-2.5">
                    <div className="text-[10px] text-zinc-500">Bit Balance (1s)</div>
                    <div className="text-zinc-100 mt-0.5">{seqResult.bitOnesPct}%</div>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="text-[10px] font-mono uppercase text-zinc-500">
                    Top Character Distribution
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {seqResult.topChars.map((tc) => (
                      <span
                        key={tc.char}
                        className="px-2 py-1 rounded border border-zinc-800 bg-zinc-900/60 text-[11px] font-mono text-zinc-300"
                      >
                        &apos;{tc.char}&apos;: {tc.pct}%
                      </span>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
