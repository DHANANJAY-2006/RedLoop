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

type WebpageData = {
  url: string;
  title: string;
  description: string;
  status: number;
  latencyMs: number;
  tls?: string | null;
  server: string;
  securityHeaders: string[];
  frameAllowed?: boolean;
  botGated?: boolean;
  headings: string[];
  paragraphs: string[];
  links: { label: string; url: string }[];
};

type SearchApiResponse = {
  query: string;
  intent: string;
  scopeBlocked: boolean;
  scopeMessage?: string | null;
  suggestions: string[];
  webpage?: WebpageData | null;
  knowledgeCard?: KnowledgeCard | null;
  results: SearchResultItem[];
};

type FilterTab = "all" | "tools" | "intel" | "web";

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
  const [filterTab, setFilterTab] = useState<FilterTab>("all");
  const [embedLive, setEmbedLive] = useState(false);

  useEffect(() => {
    if (!query.trim()) return;
    let cancelled = false;
    fetch(`${API_BASE}/api/search?q=${encodeURIComponent(query)}`)
      .then(async (res) => ({ ok: res.ok, status: res.status, json: await res.json() }))
      .then(({ ok, status, json }) => {
        if (cancelled) return;
        if (!ok) {
          setError(json?.detail ?? `Request failed (${status})`);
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

  const filteredResults = useMemo(() => {
    if (!data?.results) return [];
    if (filterTab === "all") return data.results;
    if (filterTab === "tools") return data.results.filter((r) => r.kind === "tool");
    if (filterTab === "intel") {
      return data.results.filter((r) => ["intel_ip", "intel_hash", "cve", "github"].includes(r.kind));
    }
    return data.results.filter((r) => ["knowledge", "web_article"].includes(r.kind));
  }, [data, filterTab]);

  if (loading) {
    return (
      <div className="max-w-4xl mx-auto py-8 space-y-4">
        <div className="h-4 w-56 rounded bg-zinc-800/70 animate-pulse" />
        <div className="h-20 rounded-xl bg-zinc-900/60 animate-pulse" />
        <div className="h-20 rounded-xl bg-zinc-900/60 animate-pulse" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="max-w-3xl mx-auto py-8">
        <div className="rounded-xl border border-rose-900/70 bg-rose-950/30 p-5 text-sm text-rose-200 space-y-2">
          <div className="font-semibold">Unable to load page or query</div>
          <p className="text-xs text-rose-300/90 font-mono">{error}</p>
        </div>
      </div>
    );
  }

  // ==================== DIRECT URL WEBPAGE VIEW ====================
  if (data?.webpage) {
    const wp = data.webpage;
    return (
      <div className="max-w-5xl mx-auto py-3 space-y-5 pl-fade-rise">
        {/* Browser Page Security & Privacy Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 pb-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              Privacy Reader · HTTP {wp.status} ({wp.latencyMs}ms)
            </span>
            {wp.tls && <span className="text-zinc-400">{wp.tls}</span>}
            <span className="text-zinc-500">
              Headers: {wp.securityHeaders.length}/4
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {wp.frameAllowed && (
              <button
                type="button"
                onClick={() => setEmbedLive((v) => !v)}
                className="px-3 py-1 rounded-full bg-zinc-900 hover:border-zinc-600 border border-zinc-700 text-xs text-zinc-200 transition-colors"
              >
                {embedLive ? "Privacy Reader View" : "Try Live Frame"}
              </button>
            )}
            <button
              type="button"
              onClick={() => onOpenTool("shield", { subMode: "url", target: wp.url })}
              className="px-3 py-1 rounded-full bg-red-600/20 hover:bg-red-600/35 border border-red-500/50 text-xs text-red-200 transition-colors"
            >
              Scan in Red-Shield →
            </button>
            <button
              type="button"
              onClick={() => onOpenTool("gold", { subMode: "url", target: wp.url })}
              className="px-3 py-1 rounded-full bg-zinc-900 hover:border-red-500/50 border border-zinc-700 text-xs text-zinc-200 transition-colors"
            >
              Crawl in Red-Gold →
            </button>
            <a
              href={wp.url}
              target="_blank"
              rel="noreferrer noopener"
              className="px-3 py-1 rounded-full border border-zinc-800 text-zinc-300 hover:text-white text-xs"
            >
              Open Full Site ↗
            </a>
          </div>
        </div>

        {embedLive && wp.frameAllowed ? (
          <div className="rounded-xl overflow-hidden border border-zinc-800 bg-white">
            <iframe
              src={wp.url}
              title={wp.title}
              sandbox="allow-scripts allow-same-origin allow-forms"
              referrerPolicy="no-referrer"
              className="w-full h-[72vh]"
            />
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <article className="lg:col-span-8 space-y-4">
              <div className="space-y-1">
                <div className="font-mono text-xs text-zinc-500 truncate">{wp.url}</div>
                <h1 className="text-2xl md:text-3xl font-semibold text-zinc-100">{wp.title}</h1>
                {wp.description && (
                  <p className="text-sm text-zinc-400 leading-relaxed">{wp.description}</p>
                )}
              </div>

              {(wp.botGated || wp.paragraphs.length === 0) && (
                <div className="rounded-xl border border-amber-500/35 bg-amber-500/5 p-4 text-xs text-zinc-300 space-y-2">
                  <div className="font-mono uppercase tracking-wider text-amber-300 text-[10px]">
                    Interactive JS / Embedded Protection Notice
                  </div>
                  <p className="leading-relaxed">
                    This website uses client-side rendering, anti-bot verification, or framing restrictions (X-Frame-Options) that prevent plain server-side text extraction. Open it directly in a standalone tab without leaking referrer info:
                  </p>
                  <div className="flex flex-wrap gap-2 pt-1">
                    <a
                      href={wp.url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="px-3.5 py-1.5 rounded-lg bg-red-600/20 hover:bg-red-600/35 border border-red-500/50 text-red-200 font-medium"
                    >
                      Open {wp.title} in New Browser Tab ↗
                    </a>
                    <a
                      href={`https://duckduckgo.com/?q=${encodeURIComponent(wp.url)}`}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="px-3.5 py-1.5 rounded-lg border border-zinc-700 hover:border-zinc-500 text-zinc-300"
                    >
                      Search via DuckDuckGo ↗
                    </a>
                  </div>
                </div>
              )}

              {wp.headings.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {wp.headings.map((h) => (
                    <span
                      key={h}
                      className="px-2.5 py-0.5 rounded-full border border-zinc-800 bg-zinc-900/60 text-[11px] text-zinc-300"
                    >
                      {h}
                    </span>
                  ))}
                </div>
              )}

              {wp.paragraphs.length > 0 && (
                <div className="space-y-3 pt-2 text-sm text-zinc-300 leading-relaxed">
                  {wp.paragraphs.map((para, idx) => <p key={idx}>{para}</p>)}
                </div>
              )}
            </article>

            <aside className="lg:col-span-4 rounded-xl border border-zinc-800/90 bg-zinc-950/75 p-4 space-y-3">
              <div className="text-xs font-mono uppercase tracking-wider text-zinc-400">
                Page Links ({wp.links.length})
              </div>
              {wp.links.length === 0 ? (
                <div className="text-xs text-zinc-500">No plain HTML links extracted.</div>
              ) : (
                <div className="space-y-1.5 max-h-96 overflow-y-auto pr-1">
                  {wp.links.map((lk) => (
                    <button
                      key={lk.url}
                      type="button"
                      onClick={() => onSearch(lk.url)}
                      className="w-full text-left px-2.5 py-1.5 rounded-lg hover:bg-zinc-900 text-xs transition-colors group"
                    >
                      <div className="text-red-300 group-hover:underline truncate">{lk.label}</div>
                      <div className="font-mono text-[10px] text-zinc-500 truncate">{lk.url}</div>
                    </button>
                  ))}
                </div>
              )}
            </aside>
          </div>
        )}
      </div>
    );
  }

  // ==================== STRICT CYBER & TECH SCOPE GUARD ====================
  if (data?.scopeBlocked) {
    return (
      <div className="max-w-2xl mx-auto py-10 space-y-4 pl-fade-rise">
        <div className="rounded-2xl border border-zinc-800 bg-zinc-950/80 p-6 space-y-3">
          <div className="text-xs font-mono uppercase tracking-wider text-red-400">
            Cyber &amp; Tech Search Scope Only
          </div>
          <h2 className="text-lg font-semibold text-zinc-100">
            No cybersecurity tool, threat, or technology match for &ldquo;{query}&rdquo;
          </h2>
          <p className="text-sm text-zinc-400 leading-relaxed">{data.scopeMessage}</p>
          <div className="flex flex-wrap items-center gap-2 pt-2">
            {data.suggestions.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => onSearch(s)}
                className="px-3 py-1 rounded-full border border-zinc-800 bg-zinc-900 hover:border-red-500/60 hover:text-red-200 text-xs text-zinc-300 transition-colors"
              >
                {s}
              </button>
            ))}
            <a
              href={`https://duckduckgo.com/?q=${encodeURIComponent(query)}`}
              target="_blank"
              rel="noreferrer noopener"
              className="px-3 py-1 rounded-full border border-red-500/40 bg-red-950/30 hover:bg-red-950/50 text-xs text-red-200 transition-colors"
            >
              Search Web via DuckDuckGo ↗
            </a>
          </div>
        </div>
      </div>
    );
  }

  // ==================== GOOGLE-STYLE SERP RESULTS VIEW ====================
  return (
    <div className="max-w-5xl mx-auto py-2 space-y-5 pl-fade-rise">
      {/* Google-style result tabs + DuckDuckGo Privacy Handoff */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 text-xs text-zinc-400">
        <div className="flex items-center gap-6">
          {(
            [
              ["all", "All"],
              ["tools", "Security Tools"],
              ["intel", "Threat Intel & CVEs"],
              ["web", "Docs & Tech"],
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
          target="_blank"
          rel="noreferrer noopener"
          className="pb-2 text-[11px] font-mono text-zinc-400 hover:text-red-300 transition-colors"
        >
          Search via DuckDuckGo ↗
        </a>
      </div>

      <div className="text-xs text-zinc-500">
        {filteredResults.length} result{filteredResults.length === 1 ? "" : "s"} in Cyber &amp; Tech Index
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left Clean Google Results Column */}
        <div className="lg:col-span-8 space-y-6">
          {filteredResults.map((item, i) => (
            <div key={`${item.title}-${i}`} className="space-y-1">
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <span className="h-2 w-2 rounded-full bg-red-500/80 flex-shrink-0" />
                <span className="truncate font-mono text-[11px]">
                  {item.breadcrumb ?? item.badge}
                </span>
              </div>

              {item.url ? (
                <button
                  type="button"
                  onClick={() => onSearch(item.url!)}
                  className="text-left text-lg font-medium text-sky-400 hover:underline leading-snug block"
                >
                  {item.title}
                </button>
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

              {item.actionView && item.actionLabel && (
                <div className="pt-0.5">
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
                </div>
              )}
            </div>
          ))}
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
                  <span className="text-zinc-200 leading-relaxed">{f.value}</span>
                </div>
              ))}
            </div>

            {data.knowledgeCard.url && (
              <button
                type="button"
                onClick={() => onSearch(data.knowledgeCard!.url!)}
                className="w-full mt-2 py-2 rounded-lg border border-zinc-700 hover:border-red-500/50 text-xs font-medium text-zinc-200 transition-colors"
              >
                Open Official Page in Reader →
              </button>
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
