"use client";

import { useMemo, useState } from "react";
import {
  Bookmark,
  Download,
  ListChecks,
  Plus,
  Search,
  Settings2,
  ShieldCheck,
  Trash2,
} from "./Icons";
import type { DesktopHttpHistoryEvent } from "../../lib/desktopBridge";
import {
  clearEventLogs,
  deleteOrganizerItem,
  sendItemToRepeater,
  setCustomRules,
  setExcludeOutOfScope,
  updateOrganizerItem,
  type CustomPassiveRule,
  type InspectorStoreState,
  type SeverityLevel,
} from "../../lib/inspectorStore";
import {
  exportEventsJsonl,
  exportHttpCsv,
  exportOrganizerMarkdown,
  triggerDownloadFile,
} from "../../lib/inspectorUtils";

export function LoggerTab({
  store,
  history,
}: {
  store: InspectorStoreState;
  history: DesktopHttpHistoryEvent[];
}) {
  const [view, setView] = useState<"events" | "traffic">("events");
  const [search, setSearch] = useState("");

  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return store.eventLogs;
    return store.eventLogs.filter(
      (e) =>
        e.module.toLowerCase().includes(q) ||
        e.message.toLowerCase().includes(q) ||
        e.level.toLowerCase().includes(q),
    );
  }, [store.eventLogs, search]);

  const filteredTraffic = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return history;
    return history.filter(
      (h) =>
        h.url.toLowerCase().includes(q) ||
        h.method.toLowerCase().includes(q) ||
        String(h.status).includes(q),
    );
  }, [history, search]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setView("events")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
              view === "events"
                ? "bg-rose-600/20 text-rose-200 border-rose-500/40"
                : "bg-zinc-950 text-zinc-400 border-zinc-800"
            }`}
          >
            Event Stream ({filteredEvents.length})
          </button>
          <button
            type="button"
            onClick={() => setView("traffic")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
              view === "traffic"
                ? "bg-rose-600/20 text-rose-200 border-rose-500/40"
                : "bg-zinc-950 text-zinc-400 border-zinc-800"
            }`}
          >
            All HTTP Transactions ({filteredTraffic.length})
          </button>
          <div className="relative min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter logs..."
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 pl-8 pr-3 py-1.5 text-xs text-zinc-100 outline-none focus:border-rose-500/50"
            />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() =>
              view === "events"
                ? triggerDownloadFile("redloop-events.jsonl", exportEventsJsonl(filteredEvents))
                : triggerDownloadFile("redloop-logger-http.csv", exportHttpCsv(filteredTraffic), "text/csv;charset=utf-8")
            }
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-200 hover:border-zinc-500"
          >
            <Download className="w-3.5 h-3.5" /> Export {view === "events" ? "JSONL" : "CSV"}
          </button>
          {view === "events" && (
            <button
              type="button"
              onClick={clearEventLogs}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-300 hover:border-rose-500/50"
            >
              <Trash2 className="w-3.5 h-3.5" /> Clear
            </button>
          )}
        </div>
      </div>

      {view === "events" ? (
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-950 p-3 max-h-[430px] overflow-y-auto space-y-1.5 font-mono text-xs">
          {filteredEvents.length === 0 ? (
            <div className="py-10 text-center text-zinc-500">No events logged.</div>
          ) : (
            filteredEvents.map((ev) => (
              <div
                key={ev.id}
                className="flex flex-wrap items-baseline justify-between gap-2 rounded border border-zinc-900 bg-zinc-900/40 px-2.5 py-1.5"
              >
                <div className="flex items-baseline gap-2 min-w-0">
                  <span className="text-[10px] text-zinc-500 shrink-0">
                    {new Date(ev.ts).toLocaleTimeString()}
                  </span>
                  <span className="text-[11px] text-rose-300 shrink-0">[{ev.module}]</span>
                  <span
                    className={
                      ev.level === "alert"
                        ? "text-rose-200"
                        : ev.level === "warn"
                        ? "text-amber-200"
                        : "text-zinc-200"
                    }
                  >
                    {ev.message}
                  </span>
                </div>
                <span className="text-[10px] uppercase text-zinc-500">{ev.level}</span>
              </div>
            ))
          )}
        </div>
      ) : (
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-950 max-h-[430px] overflow-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="sticky top-0 bg-zinc-900 text-[11px] uppercase text-zinc-500 border-b border-zinc-800">
              <tr>
                <th className="py-2 px-2.5">Time</th>
                <th className="py-2 px-2.5">Method</th>
                <th className="py-2 px-2.5">Status</th>
                <th className="py-2 px-2.5">URL</th>
                <th className="py-2 px-2.5">Type</th>
                <th className="py-2 px-2.5 text-right">ms</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-900">
              {filteredTraffic.map((row) => (
                <tr key={row.id} className="hover:bg-zinc-900/50 text-zinc-300">
                  <td className="py-1.5 px-2.5 text-zinc-500 whitespace-nowrap">
                    {new Date(row.ts).toLocaleTimeString()}
                  </td>
                  <td className="py-1.5 px-2.5">{row.method}</td>
                  <td className="py-1.5 px-2.5 text-emerald-300">{row.status}</td>
                  <td className="py-1.5 px-2.5 max-w-[380px] truncate">{row.url}</td>
                  <td className="py-1.5 px-2.5 text-zinc-400">{row.resourceType}</td>
                  <td className="py-1.5 px-2.5 text-right text-zinc-400">{row.durationMs}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function OrganizerTab({ store }: { store: InspectorStoreState }) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected =
    store.organizerItems.find((i) => i.id === selectedId) ?? store.organizerItems[0] ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
          <Bookmark className="w-4 h-4 text-rose-400" />
          Organizer — Saved Requests &amp; Audit Notes ({store.organizerItems.length})
        </div>
        <button
          type="button"
          disabled={store.organizerItems.length === 0}
          onClick={() =>
            triggerDownloadFile("redloop-organizer-notes.md", exportOrganizerMarkdown(store.organizerItems))
          }
          className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-zinc-500 disabled:opacity-40"
        >
          <Download className="w-3.5 h-3.5" /> Export Report (.md)
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 rounded-xl border border-zinc-800/80 bg-zinc-900/50 max-h-[430px] overflow-y-auto divide-y divide-zinc-800/60">
          {store.organizerItems.length === 0 ? (
            <div className="py-14 text-center text-xs text-zinc-500">
              No saved items yet. Click &quot;Save&quot; inside HTTP History or Repeater to triage interesting endpoints with tags and severity notes.
            </div>
          ) : (
            store.organizerItems.map((it) => (
              <div
                key={it.id}
                onClick={() => setSelectedId(it.id)}
                className={`p-3 cursor-pointer space-y-1 transition ${
                  selected?.id === it.id ? "bg-rose-500/15" : "hover:bg-zinc-900/80"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-zinc-100 truncate">{it.label}</span>
                  <span className="text-[10px] uppercase px-1.5 py-0.5 rounded border border-zinc-700 text-rose-300">
                    {it.severity}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-zinc-400 truncate">
                  {it.method} {it.url} {it.status ? `(${it.status})` : ""}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="lg:col-span-6 rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
          {selected ? (
            <>
              <div className="space-y-2">
                <label className="block text-[11px] uppercase text-zinc-500">Label</label>
                <input
                  type="text"
                  value={selected.label}
                  onChange={(e) => updateOrganizerItem(selected.id, { label: e.target.value })}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 outline-none focus:border-rose-500/50"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] uppercase text-zinc-500 mb-1">Severity</label>
                  <select
                    value={selected.severity}
                    onChange={(e) =>
                      updateOrganizerItem(selected.id, { severity: e.target.value as SeverityLevel })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
                  >
                    {["critical", "high", "medium", "low", "info"].map((s) => (
                      <option key={s} value={s}>
                        {s.toUpperCase()}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] uppercase text-zinc-500 mb-1">
                    Tags (comma-separated)
                  </label>
                  <input
                    type="text"
                    value={selected.tags.join(", ")}
                    onChange={(e) =>
                      updateOrganizerItem(selected.id, {
                        tags: e.target.value
                          .split(",")
                          .map((t) => t.trim())
                          .filter(Boolean),
                      })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] uppercase text-zinc-500 mb-1">Investigation Notes</label>
                <textarea
                  value={selected.notes}
                  onChange={(e) => updateOrganizerItem(selected.id, { notes: e.target.value })}
                  rows={5}
                  placeholder="Document auth behavior, headers, IDOR checks, or remediation context..."
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-2.5 text-xs text-zinc-100 outline-none focus:border-rose-500/50"
                />
              </div>

              <div className="flex items-center justify-between pt-1">
                <button
                  type="button"
                  onClick={() =>
                    sendItemToRepeater({
                      method: selected.method,
                      url: selected.url,
                      headers: selected.requestHeaders,
                      body: selected.requestBody,
                    })
                  }
                  className="px-3 py-1.5 rounded-lg bg-rose-600/20 border border-rose-500/40 text-xs text-rose-200 hover:bg-rose-600/30"
                >
                  Open in Repeater
                </button>
                <button
                  type="button"
                  onClick={() => deleteOrganizerItem(selected.id)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-400 hover:text-rose-300"
                >
                  <Trash2 className="w-3.5 h-3.5" /> Delete
                </button>
              </div>
            </>
          ) : (
            <div className="py-16 text-center text-xs text-zinc-500">
              Select a saved request to edit notes, severity, tags, or reopen in Repeater.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function RulesTab({ store }: { store: InspectorStoreState }) {
  const [name, setName] = useState("");
  const [severity, setSeverity] = useState<SeverityLevel>("low");
  const [target, setTarget] = useState<CustomPassiveRule["target"]>("both");
  const [pattern, setPattern] = useState("");
  const [err, setErr] = useState<string | null>(null);

  const handleAdd = () => {
    setErr(null);
    if (!name.trim() || !pattern.trim()) {
      setErr("Rule name and regex pattern are required.");
      return;
    }
    try {
      new RegExp(pattern.trim(), "i");
    } catch {
      setErr("Invalid regular expression syntax.");
      return;
    }
    const next: CustomPassiveRule[] = [
      ...store.customRules,
      {
        id: `cr-${Date.now()}`,
        enabled: true,
        name: name.trim(),
        severity,
        target,
        pattern: pattern.trim(),
      },
    ];
    setCustomRules(next);
    setName("");
    setPattern("");
  };

  return (
    <div className="space-y-4">
      {/* Custom Passive Regex Rules (safe declarative alternative to arbitrary code extensions) */}
      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
          <ListChecks className="w-4 h-4 text-rose-400" />
          Custom Passive Audit Rules (Declarative Regex Matchers)
        </div>
        <p className="text-[11px] text-zinc-400">
          Automatically inspect live response headers and Repeater bodies for internal markers, leaked config keys, or custom policy checks.
        </p>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2 text-xs">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Rule Name (e.g. Internal Staging Banner)"
            className="md:col-span-3 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-zinc-100"
          />
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
            className="md:col-span-2 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-zinc-200"
          >
            {["info", "low", "medium", "high", "critical"].map((s) => (
              <option key={s} value={s}>
                {s.toUpperCase()}
              </option>
            ))}
          </select>
          <select
            value={target}
            onChange={(e) => setTarget(e.target.value as CustomPassiveRule["target"])}
            className="md:col-span-2 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-zinc-200"
          >
            <option value="both">Headers + Body</option>
            <option value="headers">Headers Only</option>
            <option value="body">Body Only</option>
          </select>
          <input
            type="text"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            placeholder="Regex pattern (e.g. X-Staging-Node|dev-cluster)"
            className="md:col-span-4 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-zinc-100"
          />
          <button
            type="button"
            onClick={handleAdd}
            className="md:col-span-1 inline-flex items-center justify-center gap-1 rounded-lg bg-rose-600/20 border border-rose-500/40 px-2.5 py-1.5 text-rose-200 hover:bg-rose-600/30"
          >
            <Plus className="w-3.5 h-3.5" /> Add
          </button>
        </div>
        {err && <div className="text-xs text-rose-400">{err}</div>}
      </div>

      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 divide-y divide-zinc-800/60">
        {store.customRules.map((rule) => (
          <div key={rule.id} className="p-3 flex items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-3 min-w-0">
              <input
                type="checkbox"
                checked={rule.enabled}
                onChange={() =>
                  setCustomRules(
                    store.customRules.map((r) =>
                      r.id === rule.id ? { ...r, enabled: !r.enabled } : r,
                    ),
                  )
                }
                className="accent-rose-500"
              />
              <div className="min-w-0">
                <div className="font-medium text-zinc-100 flex items-center gap-2">
                  <span>{rule.name}</span>
                  <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-zinc-800 text-rose-300">
                    {rule.severity}
                  </span>
                  <span className="text-[10px] text-zinc-500">{rule.target}</span>
                </div>
                <div className="font-mono text-[11px] text-zinc-400 truncate">{rule.pattern}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setCustomRules(store.customRules.filter((r) => r.id !== rule.id))}
              className="text-zinc-500 hover:text-rose-300"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          </div>
        ))}
      </div>

      {/* Preferences & Security Scope Statement */}
      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3 text-xs">
        <div className="flex items-center gap-2 font-semibold text-zinc-200">
          <Settings2 className="w-4 h-4 text-rose-400" />
          Suite Settings &amp; Guardrails
        </div>
        <label className="flex items-center gap-2 text-zinc-300 cursor-pointer">
          <input
            type="checkbox"
            checked={store.excludeOutOfScope}
            onChange={(e) => setExcludeOutOfScope(e.target.checked)}
            className="accent-rose-500"
          />
          Hide out-of-scope hosts in Site Map &amp; HTTP History
        </label>
        <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 flex items-start gap-2.5 text-[11px] text-zinc-400">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>
            RedLoop enforces SSRF private/loopback/metadata IP blocking on backend Repeater calls and restricts automated checks strictly to non-intrusive passive hygiene auditing (missing HSTS/CSP/cookies, banner/secret leaks, entropy checks) rather than automated brute-force or exploit fuzzing.
          </span>
        </div>
      </div>
    </div>
  );
}
