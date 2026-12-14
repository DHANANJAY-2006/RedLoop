"use client";

import { useMemo, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  ArrowUpDown,
  BookmarkPlus,
  Check,
  Copy,
  FileCode2,
  FlaskConical,
  Loader2,
  Plus,
  Send,
  Sparkles,
  Terminal,
  X,
} from "./Icons";
import { API_BASE } from "../../lib/useCampaign";
import type { DesktopHttpHistoryEvent } from "../../lib/desktopBridge";
import {
  addOrganizerItem,
  addPassiveNotes,
  addRepeaterTab,
  closeRepeaterTab,
  pushEventLog,
  selectRepeaterTab,
  sendToComparer,
  sendToDecoder,
  setComparerText,
  setDecoderInput,
  setSequencerInput,
  stepRepeaterHistory,
  updateRepeaterTab,
  type InspectorStoreState,
  type RepeaterResponseData,
} from "../../lib/inspectorStore";
import {
  buildCurlCommand,
  computeHexDiff,
  computeLineDiff,
  computeWordDiff,
  extractQueryParams,
  formatHeaderLines,
  parseHeaderLines,
  runDecoderTransform,
  type DecoderOp,
} from "../../lib/inspectorUtils";

type RepeaterProps = {
  store: InspectorStoreState;
};

export function RepeaterTab({ store }: RepeaterProps) {
  const activeTab =
    store.repeaterTabs.find((t) => t.id === store.activeRepeaterId) ?? store.repeaterTabs[0];

  const [respMode, setRespMode] = useState<"pretty" | "raw" | "headers" | "render" | "notes">("pretty");
  const [curlModalOpen, setCurlModalOpen] = useState(false);
  const [curlInput, setCurlInput] = useState("");
  const [curlError, setCurlError] = useState<string | null>(null);
  const [copiedCurl, setCopiedCurl] = useState(false);

  const queryParams = useMemo(() => extractQueryParams(activeTab.url), [activeTab.url]);

  const sendRequest = async () => {
    updateRepeaterTab(activeTab.id, { loading: true, error: null });
    try {
      const headers = parseHeaderLines(activeTab.headersText);
      const customRules = store.customRules
        .filter((r) => r.enabled)
        .map((r) => ({
          name: r.name,
          severity: r.severity,
          target: r.target,
          pattern: r.pattern,
        }));

      const res = await fetch(`${API_BASE}/api/inspector/repeat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: activeTab.method,
          url: activeTab.url,
          headers,
          body: activeTab.bodyText || null,
          follow_redirects: activeTab.followRedirects,
          custom_rules: customRules,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      const respData: RepeaterResponseData = data.response;
      const resolvedUrl: string = data.request?.url || activeTab.url;
      const snap = {
        ts: new Date().toISOString(),
        method: activeTab.method,
        url: resolvedUrl,
        headersText: activeTab.headersText,
        bodyText: activeTab.bodyText,
        response: respData,
      };
      const nextHistory = [...activeTab.history.slice(0, activeTab.historyIndex + 1), snap].slice(-30);
      updateRepeaterTab(activeTab.id, {
        loading: false,
        error: null,
        url: resolvedUrl,
        response: respData,
        history: nextHistory,
        historyIndex: nextHistory.length - 1,
      });

      addPassiveNotes(resolvedUrl, activeTab.method, respData.notes || [], "repeater");
      pushEventLog(
        "Repeater",
        respData.status >= 400 ? "warn" : "info",
        `${activeTab.method} ${resolvedUrl} -> HTTP ${respData.status} (${respData.elapsedMs}ms)`,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to send request";
      updateRepeaterTab(activeTab.id, { loading: false, error: msg });
      pushEventLog("Repeater", "alert", `Repeater error: ${msg}`);
    }
  };

  const handleImportCurl = async () => {
    setCurlError(null);
    try {
      const res = await fetch(`${API_BASE}/api/inspector/parse-curl`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ command: curlInput }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Could not parse cURL");
      }
      updateRepeaterTab(activeTab.id, {
        method: data.method || "GET",
        url: data.url || activeTab.url,
        headersText: formatHeaderLines(data.headers || {}),
        bodyText: data.body || "",
        error: null,
      });
      setCurlModalOpen(false);
      setCurlInput("");
    } catch (err) {
      setCurlError(err instanceof Error ? err.message : "Invalid cURL command");
    }
  };

  const handleCopyCurl = async () => {
    const cmd = buildCurlCommand(
      activeTab.method,
      activeTab.url,
      activeTab.headersText,
      activeTab.bodyText,
    );
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCurl(true);
      setTimeout(() => setCopiedCurl(false), 1500);
    } catch {
      // Ignore clipboard failure
    }
  };

  const prettyBody = useMemo(() => {
    const raw = activeTab.response?.body || "";
    if (!raw) return "";
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  }, [activeTab.response?.body]);

  return (
    <div className="space-y-3">
      {/* Repeater Sub-Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 pb-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {store.repeaterTabs.map((t) => (
            <div
              key={t.id}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs cursor-pointer transition ${
                t.id === activeTab.id
                  ? "border-rose-500/50 bg-rose-500/15 text-rose-100"
                  : "border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:text-zinc-200"
              }`}
              onClick={() => selectRepeaterTab(t.id)}
            >
              <span className="font-mono">{t.method}</span>
              <span className="max-w-[120px] truncate">{t.name}</span>
              {store.repeaterTabs.length > 1 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    closeRepeaterTab(t.id);
                  }}
                  className="hover:text-white"
                  aria-label="Close tab"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
          ))}
          <button
            type="button"
            onClick={() => addRepeaterTab()}
            className="inline-flex items-center gap-1 rounded-lg border border-dashed border-zinc-700 px-2 py-1 text-xs text-zinc-400 hover:text-zinc-200 hover:border-zinc-500"
          >
            <Plus className="w-3.5 h-3.5" /> New
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <button
            type="button"
            disabled={activeTab.historyIndex <= 0}
            onClick={() => stepRepeaterHistory(activeTab.id, -1)}
            className="p-1.5 rounded border border-zinc-800 text-zinc-300 disabled:opacity-30 hover:border-zinc-600"
            title="Previous request in tab history"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            disabled={activeTab.historyIndex >= activeTab.history.length - 1}
            onClick={() => stepRepeaterHistory(activeTab.id, 1)}
            className="p-1.5 rounded border border-zinc-800 text-zinc-300 disabled:opacity-30 hover:border-zinc-600"
            title="Next request in tab history"
          >
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setCurlModalOpen((v) => !v)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-zinc-700 text-zinc-200 hover:border-rose-500/50"
          >
            <Terminal className="w-3.5 h-3.5" /> Import cURL
          </button>
          <button
            type="button"
            onClick={handleCopyCurl}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-zinc-700 text-zinc-200 hover:border-zinc-500"
          >
            {copiedCurl ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            Copy cURL
          </button>
          <button
            type="button"
            onClick={() =>
              addOrganizerItem({
                label: activeTab.url,
                method: activeTab.method,
                url: activeTab.url,
                status: activeTab.response?.status ?? 0,
                severity: "info",
                tags: ["repeater"],
                notes: "",
                requestHeaders: parseHeaderLines(activeTab.headersText),
                responseHeaders: activeTab.response?.headers ?? {},
                requestBody: activeTab.bodyText,
                responseBody: activeTab.response?.body,
              })
            }
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-zinc-700 text-zinc-200 hover:border-rose-500/50"
          >
            <BookmarkPlus className="w-3.5 h-3.5" /> Save
          </button>
        </div>
      </div>

      {/* cURL Import Box */}
      {curlModalOpen && (
        <div className="rounded-xl border border-rose-500/40 bg-zinc-900/90 p-3.5 space-y-2.5">
          <div className="flex items-center justify-between text-xs font-medium text-zinc-200">
            <span>Paste cURL command (from Chrome DevTools / terminal)</span>
            <button type="button" onClick={() => setCurlModalOpen(false)} className="text-zinc-400 hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
          <textarea
            value={curlInput}
            onChange={(e) => setCurlInput(e.target.value)}
            rows={4}
            placeholder="curl -X POST 'https://api.example.com/v1/items?active=1' -H 'Accept: application/json' -d '{&quot;name&quot;:&quot;test&quot;}'"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/50"
          />
          {curlError && <div className="text-xs text-rose-400">{curlError}</div>}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={handleImportCurl}
              className="px-3 py-1.5 rounded-lg bg-rose-600 text-white text-xs font-medium hover:bg-rose-500"
            >
              Parse into Tab
            </button>
          </div>
        </div>
      )}

      {/* Request URL Bar */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-2.5">
        <select
          value={activeTab.method}
          onChange={(e) => updateRepeaterTab(activeTab.id, { method: e.target.value })}
          className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-2 text-xs font-mono font-semibold text-rose-300 outline-none"
        >
          {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>

        <input
          type="text"
          value={activeTab.url}
          onChange={(e) => updateRepeaterTab(activeTab.id, { url: e.target.value })}
          onKeyDown={(e) => e.key === "Enter" && sendRequest()}
          placeholder="https://api.example.com/endpoint?param=value"
          className="flex-1 min-w-[240px] rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 outline-none focus:border-rose-500/60"
        />

        <label className="flex items-center gap-1.5 text-xs text-zinc-300 px-1 cursor-pointer">
          <input
            type="checkbox"
            checked={activeTab.followRedirects}
            onChange={(e) => updateRepeaterTab(activeTab.id, { followRedirects: e.target.checked })}
            className="accent-rose-500"
          />
          Follow 3xx
        </label>

        <button
          type="button"
          disabled={activeTab.loading}
          onClick={sendRequest}
          className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
        >
          {activeTab.loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
          Send
        </button>
      </div>

      {queryParams.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 px-1 text-[11px]">
          <span className="text-zinc-500">Query Params:</span>
          {queryParams.map((p, idx) => (
            <span
              key={`${p.key}-${idx}`}
              className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-zinc-300"
            >
              <span className="text-rose-300">{p.key}</span>={p.value || "(empty)"}
            </span>
          ))}
        </div>
      )}

      {activeTab.error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {activeTab.error}
        </div>
      )}

      {/* Request / Response Split */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Left: Request Editor */}
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-3.5 space-y-3">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-zinc-400 mb-1">
              Request Headers (Key: Value per line)
            </div>
            <textarea
              value={activeTab.headersText}
              onChange={(e) => updateRepeaterTab(activeTab.id, { headersText: e.target.value })}
              rows={8}
              spellCheck={false}
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/50"
            />
          </div>
          <div>
            <div className="text-[11px] uppercase tracking-wider text-zinc-400 mb-1">
              Request Body
            </div>
            <textarea
              value={activeTab.bodyText}
              onChange={(e) => updateRepeaterTab(activeTab.id, { bodyText: e.target.value })}
              rows={8}
              spellCheck={false}
              placeholder='{"key":"value"} or form-urlencoded payload'
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/50"
            />
          </div>
        </div>

        {/* Right: Response Inspector */}
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-3.5 space-y-3">
          {activeTab.response ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2">
                <div className="flex items-center gap-2 text-xs font-mono">
                  <span
                    className={`px-2 py-0.5 rounded font-semibold ${
                      activeTab.response.status >= 400
                        ? "bg-rose-500/20 text-rose-300"
                        : activeTab.response.status >= 300
                        ? "bg-amber-500/20 text-amber-300"
                        : "bg-emerald-500/20 text-emerald-300"
                    }`}
                  >
                    HTTP {activeTab.response.status} {activeTab.response.reason}
                  </span>
                  <span className="text-zinc-400">{activeTab.response.elapsedMs}ms</span>
                  <span className="text-zinc-500">{activeTab.response.bytes} B</span>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => sendToDecoder(activeTab.response?.body || "")}
                    className="px-2 py-0.5 rounded border border-zinc-700 text-[11px] text-zinc-300 hover:border-zinc-500"
                  >
                    Decoder
                  </button>
                  <button
                    type="button"
                    onClick={() => sendToComparer("A", activeTab.response?.body || "")}
                    className="px-2 py-0.5 rounded border border-zinc-700 text-[11px] text-zinc-300 hover:border-zinc-500"
                  >
                    Cmp A
                  </button>
                  <button
                    type="button"
                    onClick={() => sendToComparer("B", activeTab.response?.body || "")}
                    className="px-2 py-0.5 rounded border border-zinc-700 text-[11px] text-zinc-300 hover:border-zinc-500"
                  >
                    Cmp B
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5 text-xs">
                {[
                  { id: "pretty" as const, label: "Pretty" },
                  { id: "raw" as const, label: "Raw" },
                  { id: "headers" as const, label: "Headers" },
                  { id: "render" as const, label: "HTML Preview" },
                  { id: "notes" as const, label: `Audit Notes (${activeTab.response.notes.length})` },
                ].map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => setRespMode(m.id)}
                    className={`px-2.5 py-1 rounded text-[11px] font-medium ${
                      respMode === m.id
                        ? "bg-rose-600/20 text-rose-200 border border-rose-500/40"
                        : "bg-zinc-950 text-zinc-400 border border-zinc-800 hover:text-zinc-200"
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>

              {respMode === "pretty" && (
                <pre className="max-h-[340px] overflow-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap break-all">
                  {prettyBody || "(empty response body)"}
                </pre>
              )}
              {respMode === "raw" && (
                <pre className="max-h-[340px] overflow-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap break-all">
                  {activeTab.response.body || "(empty response body)"}
                </pre>
              )}
              {respMode === "headers" && (
                <pre className="max-h-[340px] overflow-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-300 whitespace-pre-wrap break-all">
                  {formatHeaderLines(activeTab.response.headers)}
                </pre>
              )}
              {respMode === "render" && (
                <div className="space-y-1.5">
                  <div className="text-[11px] text-zinc-500">
                    Sandboxed preview (`sandbox=&quot;&quot;` — scripts &amp; active navigation disabled):
                  </div>
                  <iframe
                    title="RedLoop Safe Response Preview"
                    sandbox=""
                    srcDoc={activeTab.response.body || "<p>Empty body</p>"}
                    className="w-full h-[310px] rounded-lg border border-zinc-800 bg-white"
                  />
                </div>
              )}
              {respMode === "notes" && (
                <div className="max-h-[340px] overflow-y-auto space-y-2">
                  {activeTab.response.notes.length === 0 ? (
                    <div className="py-10 text-center text-xs text-zinc-500">
                      No passive security issues flagged on this response.
                    </div>
                  ) : (
                    activeTab.response.notes.map((n, i) => (
                      <div key={i} className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 text-xs space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-medium text-zinc-100">{n.title}</span>
                          <span className="uppercase text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 text-rose-300">
                            {n.severity}
                          </span>
                        </div>
                        {n.detail && <div className="text-zinc-400 text-[11px]">{n.detail}</div>}
                        {n.evidence && (
                          <div className="font-mono text-[11px] text-amber-300 break-all">{n.evidence}</div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              )}
            </>
          ) : (
            <div className="py-24 text-center text-xs text-zinc-500">
              Send a request or import a cURL command to inspect HTTP status, headers, JSON/HTML body, and passive security checks.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function DecoderTab({ store }: { store: InspectorStoreState }) {
  const [output, setOutput] = useState("");
  const [error, setError] = useState<string | null>(null);

  const runOp = async (op: DecoderOp) => {
    setError(null);
    try {
      const res = await runDecoderTransform(store.decoderInput, op);
      setOutput(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Transform failed");
    }
  };

  const buttons: { op: DecoderOp; label: string }[] = [
    { op: "b64_enc", label: "Base64 Encode" },
    { op: "b64_dec", label: "Base64 Decode" },
    { op: "url_enc", label: "URL Encode" },
    { op: "url_dec", label: "URL Decode" },
    { op: "html_enc", label: "HTML Encode" },
    { op: "html_dec", label: "HTML Decode" },
    { op: "hex_enc", label: "Hex Encode" },
    { op: "hex_dec", label: "Hex Decode" },
    { op: "bin_enc", label: "Binary Encode" },
    { op: "bin_dec", label: "Binary Decode" },
    { op: "unicode_esc", label: "\\uXXXX Encode" },
    { op: "unicode_unesc", label: "\\uXXXX Decode" },
    { op: "jwt_dec", label: "JWT Decode" },
    { op: "json_pretty", label: "JSON Pretty" },
    { op: "sha1", label: "SHA-1" },
    { op: "sha256", label: "SHA-256" },
    { op: "sha512", label: "SHA-512" },
  ];

  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-3.5 space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-zinc-200 flex items-center gap-1.5">
            <FileCode2 className="w-4 h-4 text-rose-400" />
            Input Text
          </span>
          <button
            type="button"
            onClick={() => {
              setDecoderInput("");
              setOutput("");
              setError(null);
            }}
            className="text-[11px] text-zinc-400 hover:text-zinc-200"
          >
            Clear
          </button>
        </div>
        <textarea
          value={store.decoderInput}
          onChange={(e) => setDecoderInput(e.target.value)}
          rows={6}
          spellCheck={false}
          placeholder="Paste Base64, URL-encoded string, JWT token (header.payload.sig), JSON, Hex, or plaintext..."
          className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 outline-none focus:border-rose-500/50"
        />
      </div>

      <div className="flex flex-wrap gap-1.5">
        {buttons.map((b) => (
          <button
            key={b.op}
            type="button"
            onClick={() => runOp(b.op)}
            className="px-2.5 py-1.5 rounded-lg border border-zinc-700 bg-zinc-900 text-xs text-zinc-200 hover:border-rose-500/50 hover:text-rose-200"
          >
            {b.label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-3.5 space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-zinc-200">Transformed Output</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!output}
              onClick={() => setDecoderInput(output)}
              className="px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/10 text-[11px] text-rose-200 disabled:opacity-40 hover:bg-rose-500/20"
            >
              ↑ Use Output as Input (Chain)
            </button>
            <button
              type="button"
              disabled={!output}
              onClick={() => sendToComparer("A", output)}
              className="px-2 py-1 rounded border border-zinc-700 text-[11px] text-zinc-300 disabled:opacity-40"
            >
              Compare A
            </button>
          </div>
        </div>
        <textarea
          value={output}
          readOnly
          rows={7}
          spellCheck={false}
          className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-emerald-300 outline-none"
        />
      </div>
    </div>
  );
}

export function ComparerTab({ store }: { store: InspectorStoreState }) {
  const [diffMode, setDiffMode] = useState<"line" | "word" | "hex">("line");

  const lineRows = useMemo(
    () => (diffMode === "line" ? computeLineDiff(store.comparerA, store.comparerB) : []),
    [diffMode, store.comparerA, store.comparerB],
  );
  const wordSpans = useMemo(
    () => (diffMode === "word" ? computeWordDiff(store.comparerA, store.comparerB) : []),
    [diffMode, store.comparerA, store.comparerB],
  );
  const hexRows = useMemo(
    () => (diffMode === "hex" ? computeHexDiff(store.comparerA, store.comparerB) : []),
    [diffMode, store.comparerA, store.comparerB],
  );

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div className="space-y-1">
          <div className="flex items-center justify-between text-xs text-zinc-300">
            <span>Payload A</span>
            <button
              type="button"
              onClick={() => setComparerText("A", "")}
              className="text-[11px] text-zinc-500 hover:text-zinc-300"
            >
              Clear
            </button>
          </div>
          <textarea
            value={store.comparerA}
            onChange={(e) => setComparerText("A", e.target.value)}
            rows={6}
            spellCheck={false}
            placeholder="Paste first HTTP response, JSON, header block, or token..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/50"
          />
        </div>
        <div className="space-y-1">
          <div className="flex items-center justify-between text-xs text-zinc-300">
            <span>Payload B</span>
            <button
              type="button"
              onClick={() => setComparerText("B", "")}
              className="text-[11px] text-zinc-500 hover:text-zinc-300"
            >
              Clear
            </button>
          </div>
          <textarea
            value={store.comparerB}
            onChange={(e) => setComparerText("B", e.target.value)}
            rows={6}
            spellCheck={false}
            placeholder="Paste second payload to compare..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/50"
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          {[
            { id: "line" as const, label: "Line Diff" },
            { id: "word" as const, label: "Word / Token Diff" },
            { id: "hex" as const, label: "Bytes / Hex Diff" },
          ].map((m) => (
            <button
              key={m.id}
              type="button"
              onClick={() => setDiffMode(m.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
                diffMode === m.id
                  ? "bg-rose-600/20 text-rose-200 border-rose-500/40"
                  : "bg-zinc-900 text-zinc-400 border-zinc-800 hover:text-zinc-200"
              }`}
            >
              {m.label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => {
            const a = store.comparerA;
            const b = store.comparerB;
            setComparerText("A", b);
            setComparerText("B", a);
          }}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-300 hover:border-zinc-500"
        >
          <ArrowUpDown className="w-3.5 h-3.5" /> Swap A / B
        </button>
      </div>

      {diffMode === "line" && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-950 max-h-[340px] overflow-auto font-mono text-[11px]">
          {lineRows.map((row, idx) => (
            <div
              key={idx}
              className={`grid grid-cols-12 border-b border-zinc-900 ${
                row.type === "same"
                  ? "text-zinc-400"
                  : row.type === "add"
                  ? "bg-emerald-500/10 text-emerald-200"
                  : row.type === "del"
                  ? "bg-rose-500/10 text-rose-200"
                  : "bg-amber-500/10 text-amber-200"
              }`}
            >
              <div className="col-span-6 px-2.5 py-1 border-r border-zinc-900 whitespace-pre-wrap break-all">
                <span className="text-zinc-600 mr-2 select-none">{row.leftNum || "·"}</span>
                {row.leftText}
              </div>
              <div className="col-span-6 px-2.5 py-1 whitespace-pre-wrap break-all">
                <span className="text-zinc-600 mr-2 select-none">{row.rightNum || "·"}</span>
                {row.rightText}
              </div>
            </div>
          ))}
        </div>
      )}

      {diffMode === "word" && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-3.5 max-h-[340px] overflow-auto font-mono text-xs whitespace-pre-wrap break-all leading-relaxed">
          {wordSpans.map((sp, i) => (
            <span
              key={i}
              className={
                sp.type === "add"
                  ? "bg-emerald-500/25 text-emerald-200 rounded px-0.5"
                  : sp.type === "del"
                  ? "bg-rose-500/25 text-rose-200 line-through rounded px-0.5"
                  : "text-zinc-300"
              }
            >
              {sp.text}
            </span>
          ))}
        </div>
      )}

      {diffMode === "hex" && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-950 max-h-[340px] overflow-auto font-mono text-[11px]">
          {hexRows.map((row) => (
            <div
              key={row.offset}
              className={`grid grid-cols-12 px-2.5 py-1 border-b border-zinc-900 ${
                row.changed ? "bg-amber-500/10 text-amber-200" : "text-zinc-400"
              }`}
            >
              <div className="col-span-2 text-zinc-500">{row.offset}</div>
              <div className="col-span-5 truncate pr-2">{row.hexA} | {row.asciiA}</div>
              <div className="col-span-5 truncate">{row.hexB} | {row.asciiB}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

type EntropyReport = {
  sampleCount: number;
  uniqueCount: number;
  duplicates: number;
  minLength: number;
  maxLength: number;
  avgLength: number;
  varyingPositions: number;
  posVariancePct: number;
  shannonBitsPerChar: number;
  effectiveBits: number;
  bitOnesPct: number;
  serialCorrelation: number;
  charset: {
    lowercase: boolean;
    uppercase: boolean;
    digits: boolean;
    symbols: boolean;
    uniqueChars: number;
  };
  rating: string;
  summary: string;
  topChars: { char: string; count: number; pct: number }[];
};

export function SequencerTab({
  store,
  history,
}: {
  store: InspectorStoreState;
  history: DesktopHttpHistoryEvent[];
}) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<EntropyReport | null>(null);

  const harvestFromHistory = () => {
    const collected: string[] = [];
    for (const h of history) {
      // Collect query param values resembling tokens/ids (length >= 8)
      for (const qp of extractQueryParams(h.url)) {
        if (qp.value.length >= 8) {
          collected.push(qp.value);
        }
      }
      // Also extract non-redacted ETag / X-Request-Id / X-Correlation-Id tokens
      for (const [k, v] of Object.entries(h.responseHeaders || {})) {
        const kl = k.toLowerCase();
        if (
          (kl === "etag" || kl.includes("request-id") || kl.includes("trace") || kl.includes("nonce")) &&
          v &&
          v !== "[REDACTED]"
        ) {
          collected.push(v.replace(/^"|"$/g, ""));
        }
      }
    }
    const unique = Array.from(new Set(collected)).slice(0, 200);
    if (unique.length < 2) {
      setError("Not enough non-redacted tokens/IDs observed in HTTP History yet. Paste tokens manually or generate demo samples.");
      return;
    }
    setError(null);
    setSequencerInput(unique.join("\n"));
  };

  const generateDemoSamples = () => {
    const lines: string[] = [];
    const bytes = new Uint8Array(16);
    for (let i = 0; i < 20; i += 1) {
      crypto.getRandomValues(bytes);
      lines.push(
        Array.from(bytes)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(""),
      );
    }
    setError(null);
    setSequencerInput(lines.join("\n"));
  };

  const runAnalysis = async () => {
    setLoading(true);
    setError(null);
    try {
      const tokens = store.sequencerInput
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch(`${API_BASE}/api/inspector/entropy`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tokens }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      setReport(data);
      pushEventLog(
        "Sequencer",
        data.rating === "Weak" ? "warn" : "info",
        `Analyzed ${data.sampleCount} tokens: ${data.rating} (${data.effectiveBits} effective bits).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Entropy analysis failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
            <FlaskConical className="w-4 h-4 text-rose-400" />
            Token Entropy &amp; Randomness Analyzer (Sequencer)
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={harvestFromHistory}
              className="px-2.5 py-1 rounded-lg border border-zinc-700 text-xs text-zinc-200 hover:border-rose-500/50"
            >
              Harvest IDs/Nonces from History
            </button>
            <button
              type="button"
              onClick={generateDemoSamples}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-zinc-700 text-xs text-zinc-200 hover:border-zinc-500"
            >
              <Sparkles className="w-3.5 h-3.5 text-rose-400" /> Generate CSPRNG Samples
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={runAnalysis}
              className="px-3 py-1 rounded-lg bg-rose-600 text-white text-xs font-semibold hover:bg-rose-500 disabled:opacity-50"
            >
              {loading ? "Analyzing..." : "Analyze Entropy"}
            </button>
          </div>
        </div>

        <textarea
          value={store.sequencerInput}
          onChange={(e) => setSequencerInput(e.target.value)}
          rows={7}
          spellCheck={false}
          placeholder="Paste 2+ session tokens, CSRF nonces, reset codes, or API keys (one per line) to measure Shannon entropy, bit balance, positional variance, and serial correlation..."
          className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-200 outline-none focus:border-rose-500/50"
        />

        {error && <div className="text-xs text-rose-400">{error}</div>}
      </div>

      {report && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-7 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <div>
                <div className="text-xs text-zinc-400">Overall Randomness Verdict</div>
                <div className="text-lg font-semibold text-zinc-100">
                  {report.rating}{" "}
                  <span className="text-sm font-mono text-rose-300">
                    ({report.effectiveBits} effective bits)
                  </span>
                </div>
              </div>
              <div className="text-right font-mono text-xs text-zinc-400">
                <div>{report.sampleCount} samples ({report.uniqueCount} unique)</div>
                <div>{report.duplicates} duplicates</div>
              </div>
            </div>

            <p className="text-xs text-zinc-300">{report.summary}</p>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
              <div className="rounded-lg bg-zinc-950 border border-zinc-800 p-2.5">
                <div className="text-[10px] text-zinc-500">Shannon Bits/Char</div>
                <div className="font-mono font-semibold text-zinc-100">{report.shannonBitsPerChar}</div>
              </div>
              <div className="rounded-lg bg-zinc-950 border border-zinc-800 p-2.5">
                <div className="text-[10px] text-zinc-500">Bit 1s Balance</div>
                <div className="font-mono font-semibold text-zinc-100">{report.bitOnesPct}%</div>
              </div>
              <div className="rounded-lg bg-zinc-950 border border-zinc-800 p-2.5">
                <div className="text-[10px] text-zinc-500">Positional Variance</div>
                <div className="font-mono font-semibold text-zinc-100">{report.posVariancePct}%</div>
              </div>
              <div className="rounded-lg bg-zinc-950 border border-zinc-800 p-2.5">
                <div className="text-[10px] text-zinc-500">Serial Correlation</div>
                <div className="font-mono font-semibold text-zinc-100">{report.serialCorrelation}</div>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-2.5">
            <div className="text-xs font-semibold text-zinc-200">Top Character Distribution</div>
            <div className="space-y-1.5 max-h-[210px] overflow-y-auto">
              {report.topChars.map((item) => (
                <div key={item.char} className="flex items-center gap-2 text-xs font-mono">
                  <span className="w-7 text-center rounded bg-zinc-950 border border-zinc-800 py-0.5 text-zinc-200">
                    {item.char}
                  </span>
                  <div className="flex-1 h-2 rounded-full bg-zinc-950 overflow-hidden">
                    <div
                      className="h-full bg-rose-500/80"
                      style={{ width: `${Math.min(100, item.pct * 4)}%` }}
                    />
                  </div>
                  <span className="w-14 text-right text-zinc-400">{item.pct}%</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
