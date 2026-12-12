"use client";

import { useEffect, useMemo, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";

export type BrowserTargetView = "home" | "arena" | "shield" | "eye" | "gold" | "gpt";

type SearchResultItem = {
  kind: string;
  title: string;
  breadcrumb?: string;
  badge: string;
  summary: string;
  url?: string;
  actionView?: BrowserTargetView;
  actionSubMode?: string | null;
  actionTarget?: string;
  actionLabel?: string;
};

type KnowledgeCard = {
  title: string;
  subtitle: string;
  facts: { label: string; value: string }[];
  url?: string;
  actionView?: BrowserTargetView;
  actionSubMode?: string | null;
  actionTarget?: string;
  actionLabel?: string;
};

type SearchApiResponse = {
  query: string;
  intent: string;
  redirectUrl?: string | null;
  knowledgeCard?: KnowledgeCard | null;
  results: SearchResultItem[];
};

type FilterTab = "all" | "tools" | "intel" | "web";

export function SearchResultsView({
  query,
  onOpenTool,
  onOpenUrl,
}: {
  query: string;
  onSearch?: (q: string) => void;
  onOpenTool: (view: BrowserTargetView, opts?: { subMode?: string | null; target?: string }) => void;
  onOpenUrl?: (url: string) => void;
}) {
  const [data, setData] = useState<SearchApiResponse | null>(null);
  const [loading, setLoading] = useState(() => Boolean(query.trim()));
  const [error, setError] = useState<string | null>(null);
  const [filterTab, setFilterTab] = useState<FilterTab>("all");

  useEffect(() => {
    if (!query.trim()) return;
    let cancelled = false;
    fetch(`${API_BASE}/api/search?q=${encodeURIComponent(query)}`)
      .then(async (res) => ({ ok: res.ok, status: res.status, json: await res.json() }))
      .then(({ ok, status, json }) => {
        if (cancelled) return;
        if (!ok) {
          setError(json?.detail ?? `Request failed (${status})`);
          return;
        }
        const parsed = json as SearchApiResponse;
        if (parsed.redirectUrl) {
          if (onOpenUrl) {
            onOpenUrl(parsed.redirectUrl);
          } else {
            window.location.assign(parsed.redirectUrl);
          }
          return;
        }
        setData(parsed);
        setError(null);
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
  }, [query, onOpenUrl]);

  const filteredResults = useMemo(() => {
    if (!data?.results) return [];
    if (filterTab === "all") return data.results;
    if (filterTab === "tools") return data.results.filter((r) => r.kind === "tool");
    if (filterTab === "intel") {
      return data.results.filter((r) => ["intel_ip", "intel_hash", "cve", "github"].includes(r.kind));
    }
    return data.results.filter((r) => ["web_official", "web_article", "knowledge"].includes(r.kind));
  }, [data, filterTab]);

  if (loading) {
    return (
      <div className="max-w-4xl mx-auto py-8 space-y-4">
        <div className="text-xs font-mono text-zinc-400">Loading &ldquo;{query}&rdquo;...</div>
        <div className="h-20 rounded-xl bg-zinc-900/60 animate-pulse" />
        <div className="h-20 rounded-xl bg-zinc-900/60 animate-pulse" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="max-w-3xl mx-auto py-8">
        <div className="rounded-xl border border-rose-900/70 bg-rose-950/30 p-5 text-sm text-rose-200 space-y-2">
          <div className="font-semibold">Unable to open &ldquo;{query}&rdquo;</div>
          <p className="text-xs text-rose-300/90 font-mono">{error}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-5xl mx-auto py-2 space-y-5 pl-fade-rise">
      {/* Google-style result filter strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 text-xs text-zinc-400">
        <div className="flex items-center gap-6">
          {(
            [
              ["all", "All"],
              ["tools", "Security Tools"],
              ["intel", "Threat Intel & CVEs"],
              ["web", "Websites & Docs"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setFilterTab(id)}
              className={[
                "pb-2.5 border-b-2 transition-colors",
                filterTab === id
                  ? "border-red-500 text-red-300 font-medium"
                  : "border-transparent hover:text-zinc-200",
              ].join(" ")}
            >
              {label}
            </button>
          ))}
        </div>

        <a
          href={`https://duckduckgo.com/?q=${encodeURIComponent(query)}`}
          rel="noreferrer"
          className="pb-2 text-[11px] font-mono text-zinc-400 hover:text-red-300 transition-colors"
        >
          More on DuckDuckGo →
        </a>
      </div>

      <div className="text-xs text-zinc-500">
        About {filteredResults.length} result{filteredResults.length === 1 ? "" : "s"}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left Google-Style Results Column (Same-Tab Direct Redirect on Click) */}
        <div className="lg:col-span-8 space-y-6">
          {filteredResults.length === 0 ? (
            <div className="text-sm text-zinc-400 py-4 space-y-2">
              <p>No direct results in this filter.</p>
              <a
                href={`https://duckduckgo.com/?q=${encodeURIComponent(query)}`}
                rel="noreferrer"
                className="text-sky-400 hover:underline text-sm inline-block"
              >
                Continue searching &ldquo;{query}&rdquo; on DuckDuckGo →
              </a>
            </div>
          ) : (
            filteredResults.map((item, i) => (
              <div key={`${item.title}-${i}`} className="space-y-1">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <span
                    className={`h-2 w-2 rounded-full flex-shrink-0 ${
                      item.kind === "web_official" ? "bg-emerald-400" : "bg-red-500/80"
                    }`}
                  />
                  <span className="truncate font-mono text-[11px]">
                    {item.breadcrumb ?? item.badge}
                  </span>
                </div>

                {item.url ? (
                  onOpenUrl ? (
                    <button
                      type="button"
                      onClick={() => onOpenUrl(item.url!)}
                      className="text-left text-lg font-medium text-sky-400 hover:underline leading-snug block"
                    >
                      {item.title}
                    </button>
                  ) : (
                    <a
                      href={item.url}
                      rel="noreferrer"
                      className="text-left text-lg font-medium text-sky-400 hover:underline leading-snug block"
                    >
                      {item.title}
                    </a>
                  )
                ) : item.actionView ? (
                  <button
                    type="button"
                    onClick={() =>
                      onOpenTool(item.actionView!, {
                        subMode: item.actionSubMode,
                        target: item.actionTarget,
                      })
                    }
                    className="text-left text-lg font-medium text-red-300 hover:underline leading-snug block"
                  >
                    {item.title}
                  </button>
                ) : (
                  <div className="text-lg font-medium text-zinc-100 leading-snug">{item.title}</div>
                )}

                <p className="text-sm text-zinc-300/90 leading-relaxed">{item.summary}</p>

                <div className="flex flex-wrap items-center gap-4 pt-0.5">
                  {item.url && (
                    <button
                      type="button"
                      onClick={() =>
                        onOpenTool("shield", { subMode: "url", target: item.url })
                      }
                      className="text-[11px] font-mono text-zinc-500 hover:text-red-300 transition-colors"
                    >
                      Scan URL in AppSec Scanner
                    </button>
                  )}

                  {item.actionView && item.actionLabel && (
                    <button
                      type="button"
                      onClick={() =>
                        onOpenTool(item.actionView!, {
                          subMode: item.actionSubMode,
                          target: item.actionTarget,
                        })
                      }
                      className="text-xs font-mono text-red-400 hover:text-red-300 hover:underline"
                    >
                      {item.actionLabel}
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>

        {/* Right Google-Style Knowledge Card */}
        {data?.knowledgeCard && (
          <aside className="lg:col-span-4 rounded-2xl border border-zinc-800/90 bg-zinc-950/75 p-5 space-y-3">
            <div>
              <h2 className="text-lg font-semibold text-zinc-100">
                {data.knowledgeCard.title}
              </h2>
              <div className="text-xs text-red-400">{data.knowledgeCard.subtitle}</div>
            </div>

            <div className="space-y-2 border-t border-zinc-800/80 pt-3 text-xs">
              {data.knowledgeCard.facts.map((f) => (
                <div key={f.label} className="space-y-0.5">
                  <span className="text-zinc-500 font-medium">{f.label}: </span>
                  <span className="text-zinc-200 leading-relaxed break-all">{f.value}</span>
                </div>
              ))}
            </div>

            {data.knowledgeCard.url && (
              onOpenUrl ? (
                <button
                  type="button"
                  onClick={() => onOpenUrl(data.knowledgeCard!.url!)}
                  className="block w-full text-center mt-2 py-2 rounded-lg border border-zinc-700 hover:border-red-500/50 text-xs font-medium text-zinc-200 transition-colors"
                >
                  Visit Website →
                </button>
              ) : (
                <a
                  href={data.knowledgeCard.url}
                  rel="noreferrer"
                  className="block w-full text-center mt-2 py-2 rounded-lg border border-zinc-700 hover:border-red-500/50 text-xs font-medium text-zinc-200 transition-colors"
                >
                  Visit Website →
                </a>
              )
            )}

            {data.knowledgeCard.actionView && data.knowledgeCard.actionLabel && (
              <button
                type="button"
                onClick={() =>
                  onOpenTool(data.knowledgeCard!.actionView!, {
                    subMode: data.knowledgeCard!.actionSubMode,
                    target: data.knowledgeCard!.actionTarget,
                  })
                }
                className="w-full mt-2 py-2 rounded-lg bg-red-600/20 hover:bg-red-600/35 border border-red-500/50 text-xs font-medium text-red-200 transition-colors"
              >
                {data.knowledgeCard.actionLabel}
              </button>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
