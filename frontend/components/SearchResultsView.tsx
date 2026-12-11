"use client";

import { useEffect, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";

export type BrowserTargetView = "home" | "arena" | "shield" | "eye" | "gold" | "gpt";

type SearchAction = {
  label: string;
  view: BrowserTargetView;
  subMode?: string | null;
  target?: string;
};

type SearchResultItem = {
  kind: string;
  title: string;
  badge: string;
  summary: string;
  actionView?: BrowserTargetView;
  actionSubMode?: string | null;
  actionTarget?: string;
  actionLabel?: string;
  actions?: SearchAction[];
};

type SearchApiResponse = {
  query: string;
  intent: string;
  scopeBlocked: boolean;
  scopeMessage?: string | null;
  suggestions: string[];
  results: SearchResultItem[];
};

export function SearchResultsView({
  query,
  onSearch,
  onOpenTool,
}: {
  query: string;
  onSearch: (q: string) => void;
  onOpenTool: (view: BrowserTargetView, opts?: { subMode?: string | null; target?: string }) => void;
}) {
  const [data, setData] = useState<SearchApiResponse | null>(null);
  const [loading, setLoading] = useState(() => Boolean(query.trim()));
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!query.trim()) return;
    let cancelled = false;
    fetch(`${API_BASE}/api/search?q=${encodeURIComponent(query)}`)
      .then(async (res) => ({ ok: res.ok, status: res.status, json: await res.json() }))
      .then(({ ok, status, json }) => {
        if (cancelled) return;
        if (!ok) {
          setError(json?.detail ?? `Search failed (${status})`);
        } else {
          setData(json as SearchApiResponse);
          setError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Network error");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [query]);

  return (
    <div className="w-full max-w-4xl mx-auto py-4 space-y-5 pl-fade-rise">
      {/* Search summary header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-red-950/60 pb-3">
        <div className="space-y-0.5">
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-red-400">
            RedLoop Cyber &amp; Tech Search · Intent:{" "}
            <span className="text-zinc-200">{data?.intent ?? (loading ? "resolving..." : "unknown")}</span>
          </div>
          <h2 className="text-lg md:text-xl font-semibold text-zinc-100">
            Results for <span className="text-red-300 font-mono">&ldquo;{query}&rdquo;</span>
          </h2>
        </div>

        <span className="px-2.5 py-1 rounded border border-red-900/50 bg-red-950/30 font-mono text-[10px] uppercase tracking-wider text-red-300">
          Scope: Tools · Threats · Technology Only
        </span>
      </div>

      {loading && (
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 p-6 font-mono text-xs text-zinc-400 animate-pulse">
          Querying RedLoop index &amp; live threat feeds (OSV.dev / Shodan InternetDB / MalwareBazaar / GitHub)...
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-900 bg-rose-950/40 p-4 font-mono text-xs text-rose-300">
          {error}
        </div>
      )}

      {!loading && data?.scopeBlocked && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/5 p-5 space-y-3">
          <div className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-amber-300">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            Scope Restricted: Tools &amp; Technology Index Only
          </div>
          <p className="text-sm text-zinc-300 leading-relaxed">{data.scopeMessage}</p>
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="font-mono text-[11px] text-zinc-500">Try searching:</span>
            {data.suggestions.map((s) => (
              <button
                key={s}
                onClick={() => onSearch(s)}
                className="px-2.5 py-1 rounded border border-zinc-800 bg-zinc-900/70 hover:border-red-500/60 hover:text-red-200 font-mono text-xs text-zinc-300 transition-colors"
              >
                {s}
              </button>
            ))}
          </div>
        </div>
      )}

      {!loading && data && !data.scopeBlocked && (
        <div className="space-y-3">
          {data.results.map((item, i) => (
            <article
              key={`${item.title}-${i}`}
              className="rounded-xl border border-zinc-800/90 bg-zinc-950/80 hover:border-red-500/50 p-4 md:p-5 space-y-2.5 transition-colors shadow-[0_0_24px_-16px_rgba(239,68,68,0.45)]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="px-2 py-0.5 rounded border border-red-500/40 bg-red-500/10 font-mono text-[10px] uppercase tracking-wider text-red-300">
                  {item.badge}
                </span>
                <span className="font-mono text-[10px] uppercase text-zinc-500">
                  {item.kind}
                </span>
              </div>

              <h3 className="text-base font-semibold text-zinc-100">{item.title}</h3>
              <p className="text-xs md:text-sm text-zinc-400 leading-relaxed">{item.summary}</p>

              <div className="pt-1 flex flex-wrap gap-2">
                {item.actions?.map((act) => (
                  <button
                    key={act.label}
                    onClick={() =>
                      onOpenTool(act.view, { subMode: act.subMode, target: act.target })
                    }
                    className="px-3.5 py-1.5 rounded-md border border-red-500/50 bg-red-600/15 hover:bg-red-600/30 font-mono text-xs text-red-200 transition-colors"
                  >
                    {act.label}
                  </button>
                ))}

                {item.actionView && item.actionLabel && (
                  <button
                    onClick={() =>
                      onOpenTool(item.actionView!, {
                        subMode: item.actionSubMode,
                        target: item.actionTarget,
                      })
                    }
                    className="px-3.5 py-1.5 rounded-md border border-red-500/50 bg-red-600/15 hover:bg-red-600/30 font-mono text-xs text-red-200 transition-colors"
                  >
                    {item.actionLabel}
                  </button>
                )}
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
