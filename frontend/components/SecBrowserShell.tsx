"use client";

import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";
import { AppView, HomeShowcase, SHOWCASE_MODULES } from "./HomeShowcase";
import { LiveConsole } from "./LiveConsole";
import { RedEye } from "./RedEye";
import { RedGold } from "./RedGold";
import { RedGptPanel } from "./RedGptPanel";
import { RedShield } from "./RedShield";
import { SearchResultsView } from "./SearchResultsView";

type TabEntry = {
  id: string;
  view: AppView | "search";
  title: string;
  subMode?: string | null;
  target?: string;
  query?: string;
  reloadKey: number;
};

type NavSnapshot = {
  view: AppView | "search";
  title: string;
  subMode?: string | null;
  target?: string;
  query?: string;
};

type ToolMenuGroup = {
  heading: string;
  items: {
    id: string;
    label: string;
    badge: string;
    view: AppView;
    subMode?: string | null;
    live?: boolean;
  }[];
};

const KALI_TOOL_GROUPS: ToolMenuGroup[] = [
  {
    heading: "01 · Offensive & Purple Sim",
    items: [
      { id: "arena", label: "Red-Arena", badge: "SIM", view: "arena", live: true },
    ],
  },
  {
    heading: "02 · Vulnerability Analysis",
    items: [
      { id: "shield-code", label: "Code Audit", badge: "SAST", view: "shield", subMode: "code", live: true },
      { id: "shield-deps", label: "Dependencies", badge: "OSV", view: "shield", subMode: "dependencies", live: true },
      { id: "shield-url", label: "Live Probe", badge: "HTTP", view: "shield", subMode: "url", live: true },
      { id: "shield-gh", label: "GitHub Audit", badge: "CI", view: "shield", subMode: "github", live: true },
    ],
  },
  {
    heading: "03 · Digital Forensics",
    items: [
      { id: "eye", label: "Red-Eye", badge: "DFIR", view: "eye", live: true },
    ],
  },
  {
    heading: "04 · Web Boundary Mapping",
    items: [
      { id: "gold-url", label: "Live URL Crawl", badge: "GOLD", view: "gold", subMode: "url", live: true },
      { id: "gold-trace", label: "HAR / Log Model", badge: "TRACE", view: "gold", subMode: "trace", live: true },
    ],
  },
  {
    heading: "05 · AI Assistant",
    items: [
      { id: "gpt", label: "Red-GPT", badge: "SOON", view: "gpt", live: false },
    ],
  },
];

function formatTabUri(tab: TabEntry): string {
  if (tab.view === "search") {
    const q = tab.query ?? "";
    if (/^https?:\/\//i.test(q)) return q;
    return `redloop://search?q=${q}`;
  }
  if (tab.view === "home") return "";
  return tab.subMode ? `redloop://${tab.view}/${tab.subMode}` : `redloop://${tab.view}`;
}

function formatTitle(view: AppView | "search", subMode?: string | null, query?: string): string {
  if (view === "search") {
    const q = (query ?? "").replace(/^https?:\/\//i, "");
    return q.slice(0, 20) || "Search";
  }
  if (view === "home") return "New Tab";
  if (view === "shield" && subMode) {
    const names: Record<string, string> = {
      code: "Code Audit",
      dependencies: "Dependencies",
      url: "Live Probe",
      github: "GitHub Audit",
    };
    return names[subMode] ?? "Red-Shield";
  }
  if (view === "gold" && subMode) {
    return subMode === "url" ? "URL Crawl" : "HAR Modeler";
  }
  const mod = SHOWCASE_MODULES.find((m) => m.id === view);
  return mod?.name ?? "RedLoop";
}

export function SecBrowserShell() {
  const omniboxRef = useRef<HTMLInputElement>(null);
  const nextTabId = useRef(2);

  const [tabs, setTabs] = useState<TabEntry[]>([
    { id: "tab-1", view: "home", title: "New Tab", reloadKey: 0 },
  ]);
  const [activeTabId, setActiveTabId] = useState("tab-1");
  const [historyByTab, setHistoryByTab] = useState<Record<string, { stack: NavSnapshot[]; idx: number }>>({
    "tab-1": { stack: [{ view: "home", title: "New Tab" }], idx: 0 },
  });

  // Left Kali Tools Drawer starts closed so the browser opens as clean/minimal as Chrome
  const [toolsDrawerOpen, setToolsDrawerOpen] = useState(false);
  const [omniboxText, setOmniboxText] = useState("");
  const [omniboxFocused, setOmniboxFocused] = useState(false);
  const [kernelOnline, setKernelOnline] = useState<boolean | null>(null);

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0],
    [tabs, activeTabId],
  );

  const activeUri = formatTabUri(activeTab);

  useEffect(() => {
    let active = true;
    fetch(`${API_BASE}/api/health`)
      .then((r) => {
        if (active) setKernelOnline(r.ok);
      })
      .catch(() => {
        if (active) setKernelOnline(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        omniboxRef.current?.focus();
        omniboxRef.current?.select();
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
        e.preventDefault();
        omniboxRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const navigateTab = (
    tabId: string,
    next: { view: AppView | "search"; subMode?: string | null; target?: string; query?: string },
    pushHistory = true,
  ) => {
    const title = formatTitle(next.view, next.subMode, next.query);
    setTabs((prev) =>
      prev.map((t) =>
        t.id === tabId
          ? {
              ...t,
              view: next.view,
              title,
              subMode: next.subMode ?? null,
              target: next.target,
              query: next.query,
              reloadKey: next.target || next.subMode ? t.reloadKey + 1 : t.reloadKey,
            }
          : t,
      ),
    );
    if (pushHistory) {
      setHistoryByTab((prev) => {
        const cur = prev[tabId] ?? { stack: [], idx: -1 };
        const sliced = cur.stack.slice(0, cur.idx + 1);
        const snap: NavSnapshot = {
          view: next.view,
          title,
          subMode: next.subMode ?? null,
          target: next.target,
          query: next.query,
        };
        const nextStack = [...sliced, snap];
        return { ...prev, [tabId]: { stack: nextStack, idx: nextStack.length - 1 } };
      });
    }
    setOmniboxText(
      next.view === "search" ? next.query ?? "" : formatTabUri({ id: tabId, view: next.view, title, subMode: next.subMode, query: next.query, reloadKey: 0 }),
    );
    setOmniboxFocused(false);
    setToolsDrawerOpen(false);
  };

  const openOrSwitchView = (
    view: AppView,
    opts?: { subMode?: string | null; target?: string; newTab?: boolean },
  ) => {
    const forceNewTab = opts?.newTab ?? false;
    const requestedSubMode = opts?.subMode ?? null;
    const existing =
      !forceNewTab && !opts?.target
        ? tabs.find(
            (t) => t.view === view && (t.subMode ?? null) === requestedSubMode,
          )
        : undefined;

    if (existing) {
      setActiveTabId(existing.id);
      setOmniboxText(formatTabUri(existing));
      setToolsDrawerOpen(false);
      return;
    }

    if (!forceNewTab && activeTab.view === "home") {
      navigateTab(activeTab.id, {
        view,
        subMode: opts?.subMode,
        target: opts?.target,
      });
      return;
    }

    if (!forceNewTab && tabs.length < 8 && activeTab.view !== view) {
      const id = `tab-${nextTabId.current++}`;
      const title = formatTitle(view, opts?.subMode);
      const entry: TabEntry = {
        id,
        view,
        title,
        subMode: opts?.subMode ?? null,
        target: opts?.target,
        reloadKey: 0,
      };
      setTabs((prev) => [...prev, entry]);
      setHistoryByTab((prev) => ({
        ...prev,
        [id]: {
          stack: [{ view, title, subMode: opts?.subMode ?? null, target: opts?.target }],
          idx: 0,
        },
      }));
      setActiveTabId(id);
      setOmniboxText(formatTabUri(entry));
      setToolsDrawerOpen(false);
      return;
    }

    navigateTab(activeTab.id, {
      view,
      subMode: opts?.subMode,
      target: opts?.target,
    });
  };

  const switchToTab = (tab: TabEntry) => {
    setActiveTabId(tab.id);
    setOmniboxText(formatTabUri(tab));
  };

  const addNewTab = () => {
    const id = `tab-${nextTabId.current++}`;
    const entry: TabEntry = { id, view: "home", title: "New Tab", reloadKey: 0 };
    setTabs((prev) => [...prev, entry]);
    setHistoryByTab((prev) => ({
      ...prev,
      [id]: { stack: [{ view: "home", title: "New Tab" }], idx: 0 },
    }));
    setActiveTabId(id);
    setOmniboxText("");
  };

  const closeTab = (id: string) => {
    if (tabs.length <= 1) return;
    const idx = tabs.findIndex((t) => t.id === id);
    const filtered = tabs.filter((t) => t.id !== id);
    setTabs(filtered);
    if (activeTabId === id) {
      const fallback = filtered[Math.max(0, idx - 1)];
      setActiveTabId(fallback.id);
      setOmniboxText(formatTabUri(fallback));
    }
  };

  const goBack = () => {
    const h = historyByTab[activeTab.id];
    if (!h || h.idx <= 0) return;
    const nextIdx = h.idx - 1;
    const snap = h.stack[nextIdx];
    setHistoryByTab((prev) => ({ ...prev, [activeTab.id]: { ...h, idx: nextIdx } }));
    navigateTab(activeTab.id, snap, false);
  };

  const goForward = () => {
    const h = historyByTab[activeTab.id];
    if (!h || h.idx >= h.stack.length - 1) return;
    const nextIdx = h.idx + 1;
    const snap = h.stack[nextIdx];
    setHistoryByTab((prev) => ({ ...prev, [activeTab.id]: { ...h, idx: nextIdx } }));
    navigateTab(activeTab.id, snap, false);
  };

  const reloadActiveTab = () => {
    setTabs((prev) =>
      prev.map((t) => (t.id === activeTab.id ? { ...t, reloadKey: t.reloadKey + 1 } : t)),
    );
  };

  const runSearchQuery = (rawQuery: string) => {
    const q = rawQuery.trim();
    if (!q) return;
    const ql = q.toLowerCase();
    if (ql === "redloop://newtab" || ql === "redloop://home") {
      navigateTab(activeTab.id, { view: "home" });
      return;
    }
    if (ql.startsWith("redloop://")) {
      const mod = ql.replace("redloop://", "").split("/")[0];
      if (mod === "arena" || mod === "shield" || mod === "eye" || mod === "gold" || mod === "gpt") {
        navigateTab(activeTab.id, { view: mod });
        return;
      }
    }
    navigateTab(activeTab.id, { view: "search", query: q });
  };

  const handleOmniboxSubmit = (e: FormEvent) => {
    e.preventDefault();
    runSearchQuery(omniboxText);
    omniboxRef.current?.blur();
  };

  const curHist = historyByTab[activeTab.id];
  const canBack = Boolean(curHist && curHist.idx > 0);
  const canForward = Boolean(curHist && curHist.idx < curHist.stack.length - 1);

  const matchingQuickTools = useMemo(() => {
    const q = omniboxText.trim().toLowerCase();
    if (!q) return SHOWCASE_MODULES;
    return SHOWCASE_MODULES.filter((m) =>
      `${m.name} ${m.kaliCategory} ${m.subtitle}`.toLowerCase().includes(q),
    );
  }, [omniboxText]);

  return (
    <div className="min-h-screen flex flex-col text-zinc-200">
      {/* ==================== CHROME-MINIMAL 2-ROW TOP FRAME ==================== */}
      <header className="sticky top-0 z-40 bg-zinc-950/90 backdrop-blur-md border-b border-red-950/40 select-none">
        {/* ROW 1: Chrome Tab Strip */}
        <div className="flex items-end gap-1 px-2.5 pt-2 h-10 overflow-x-auto">
          {tabs.map((tab) => {
            const active = tab.id === activeTab.id;
            return (
              <div
                key={tab.id}
                onClick={() => switchToTab(tab)}
                className={[
                  "group flex items-center gap-2 pl-3 pr-2 py-1.5 rounded-t-xl text-xs max-w-[190px] flex-shrink-0 cursor-pointer transition-colors",
                  active
                    ? "bg-[#150c10] text-zinc-100 border-t border-x border-red-900/40"
                    : "text-zinc-400 hover:bg-zinc-900/60 hover:text-zinc-200",
                ].join(" ")}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full flex-shrink-0 ${
                    active ? "bg-red-500" : "bg-zinc-600"
                  }`}
                />
                <span className="truncate text-[11px]">{tab.title}</span>
                {tabs.length > 1 && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      closeTab(tab.id);
                    }}
                    className="ml-auto h-4 w-4 rounded-full flex items-center justify-center text-zinc-500 hover:text-white hover:bg-white/10 text-[11px]"
                    aria-label={`Close ${tab.title}`}
                  >
                    ×
                  </button>
                )}
              </div>
            );
          })}

          <button
            type="button"
            onClick={addNewTab}
            className="h-7 w-7 mb-0.5 rounded-full hover:bg-zinc-800/80 text-zinc-400 hover:text-white flex items-center justify-center text-sm flex-shrink-0 transition-colors"
            title="New Tab"
          >
            +
          </button>
        </div>

        {/* ROW 2: Symmetric Chrome Toolbar (Tools + Nav Left · Dead-Center Omnibox · Balanced Right) */}
        <div className="flex md:grid md:grid-cols-[1fr_minmax(0,640px)_1fr] items-center gap-2.5 px-3 py-1.5 bg-[#150c10]">
          {/* Left: Kali Tools Button + Chrome Nav Arrows */}
          <div className="flex items-center gap-1 flex-shrink-0">
            <button
              type="button"
              onClick={() => setToolsDrawerOpen((o) => !o)}
              className={[
                "inline-flex items-center gap-1.5 px-2.5 h-8 rounded-full text-xs font-medium transition-colors mr-1",
                toolsDrawerOpen
                  ? "bg-red-600/25 text-red-200 border border-red-500/50"
                  : "text-zinc-300 hover:bg-white/[0.07]",
              ].join(" ")}
              title="Open Kali-Red Security Tools Menu"
            >
              <svg className="w-3.5 h-3.5 text-red-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M4 6h16M4 12h16M4 18h10" />
              </svg>
              <span>Tools</span>
            </button>

            <button
              type="button"
              onClick={goBack}
              disabled={!canBack}
              className="h-8 w-8 rounded-full hover:bg-white/[0.07] disabled:opacity-30 flex items-center justify-center text-zinc-300 text-sm"
              title="Back"
            >
              ←
            </button>
            <button
              type="button"
              onClick={goForward}
              disabled={!canForward}
              className="h-8 w-8 rounded-full hover:bg-white/[0.07] disabled:opacity-30 flex items-center justify-center text-zinc-300 text-sm"
              title="Forward"
            >
              →
            </button>
            <button
              type="button"
              onClick={reloadActiveTab}
              className="h-8 w-8 rounded-full hover:bg-white/[0.07] flex items-center justify-center text-zinc-300 text-sm"
              title="Reload"
            >
              ↻
            </button>
            <button
              type="button"
              onClick={() => navigateTab(activeTab.id, { view: "home" })}
              className="hidden sm:flex h-8 w-8 rounded-full hover:bg-white/[0.07] flex items-center justify-center text-zinc-300 text-sm"
              title="Home"
            >
              ⌂
            </button>
          </div>

          {/* CENTER UPPER SEARCH & ADDRESS BAR (Optically Centered) */}
          <div className="relative flex-1 w-full">
            <form
              onSubmit={handleOmniboxSubmit}
              className="flex items-center h-8 rounded-full bg-zinc-950/90 border border-zinc-800 hover:border-red-900/60 focus-within:border-red-500/75 px-3 gap-2 transition-colors"
            >
              <svg
                className="w-3.5 h-3.5 text-zinc-500 flex-shrink-0"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                {activeUri ? (
                  <path d="M7 11V7a5 5 0 0110 0v4M5 11h14v10H5z" />
                ) : (
                  <>
                    <circle cx="11" cy="11" r="7" />
                    <path d="M21 21l-4.35-4.35" />
                  </>
                )}
              </svg>

              <input
                ref={omniboxRef}
                value={omniboxText}
                onFocus={() => setOmniboxFocused(true)}
                onBlur={() => window.setTimeout(() => setOmniboxFocused(false), 160)}
                onChange={(e) => setOmniboxText(e.target.value)}
                placeholder="Search RedLoop or type a URL"
                className="flex-1 bg-transparent text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none min-w-0"
              />

              {omniboxText && (
                <button
                  type="button"
                  onClick={() => setOmniboxText("")}
                  className="text-zinc-500 hover:text-zinc-200 text-xs px-1"
                  aria-label="Clear"
                >
                  ×
                </button>
              )}
            </form>

            {omniboxFocused && (
              <div className="absolute left-0 right-0 mt-1.5 rounded-2xl border border-zinc-800 bg-zinc-950/95 backdrop-blur-md shadow-2xl p-2 z-50 space-y-1">
                {omniboxText.trim() && (
                  <button
                    type="button"
                    onMouseDown={() => runSearchQuery(omniboxText)}
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl hover:bg-red-500/10 text-left text-xs text-zinc-100"
                  >
                    <span className="text-red-400">🔍</span>
                    <span className="truncate">Search Cyber Index for &ldquo;{omniboxText.trim()}&rdquo;</span>
                  </button>
                )}

                {matchingQuickTools.slice(0, 4).map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onMouseDown={() => openOrSwitchView(m.id)}
                    className="w-full flex items-center justify-between px-3 py-1.5 rounded-xl hover:bg-white/[0.05] text-left transition-colors"
                  >
                    <div className="min-w-0">
                      <span className="text-xs font-medium text-zinc-200 mr-2">{m.name}</span>
                      <span className="text-[11px] text-zinc-500">{m.subtitle}</span>
                    </div>
                    <span className="text-[10px] font-mono text-red-400 flex-shrink-0">Open</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Right: Balanced Chrome Status & Quick New Tab Action */}
          <div className="flex items-center justify-end gap-1.5 flex-shrink-0">
            <span
              className="inline-flex items-center gap-1.5 px-2.5 h-8 rounded-full text-[11px] font-mono text-zinc-400"
              title="Backend API Status"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  kernelOnline === true
                    ? "bg-emerald-400"
                    : kernelOnline === false
                    ? "bg-rose-400"
                    : "bg-zinc-500"
                }`}
              />
              <span className="hidden md:inline">
                {kernelOnline === true ? "Ready" : kernelOnline === false ? "Offline" : "..."}
              </span>
            </span>

            <button
              type="button"
              onClick={addNewTab}
              title="New Tab"
              className="hidden sm:flex h-8 w-8 rounded-full hover:bg-white/[0.07] items-center justify-center text-zinc-400 hover:text-white text-base transition-colors"
            >
              +
            </button>
          </div>
        </div>
      </header>

      {/* ==================== KALI-RED SLIDE-OUT TOOLS DRAWER (On Demand) ==================== */}
      {toolsDrawerOpen && (
        <div className="fixed inset-0 top-[84px] z-50 flex">
          <aside className="w-68 bg-zinc-950/95 backdrop-blur-xl border-r border-red-900/50 p-3 flex flex-col overflow-y-auto space-y-4 shadow-2xl pl-fade-rise">
            <div className="flex items-center justify-between px-1 pb-2 border-b border-zinc-800/80">
              <span className="font-mono text-[11px] uppercase tracking-[0.18em] text-red-400 font-semibold">
                RedLoop Tools
              </span>
              <button
                type="button"
                onClick={() => setToolsDrawerOpen(false)}
                className="text-xs font-mono text-zinc-500 hover:text-zinc-200 px-1.5"
              >
                ×
              </button>
            </div>

            {KALI_TOOL_GROUPS.map((grp) => (
              <div key={grp.heading} className="space-y-1">
                <div className="px-2 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  {grp.heading}
                </div>
                {grp.items.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() =>
                      openOrSwitchView(item.view, { subMode: item.subMode ?? null })
                    }
                    className="w-full flex items-center justify-between px-2.5 py-2 rounded-lg hover:bg-red-500/10 border border-transparent hover:border-red-500/30 text-left text-xs text-zinc-200 transition-colors"
                  >
                    <span>{item.label}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded font-mono text-[9px] ${
                        item.live === false
                          ? "bg-amber-500/15 text-amber-300"
                          : "bg-red-500/15 text-red-300"
                      }`}
                    >
                      {item.badge}
                    </span>
                  </button>
                ))}
              </div>
            ))}
          </aside>
          <div
            className="flex-1 bg-black/45"
            onClick={() => setToolsDrawerOpen(false)}
          />
        </div>
      )}

      {/* ==================== BROWSER VIEWPORT ==================== */}
      <main className="flex-1 w-full">
        {tabs.map((tab) => {
          const isVisible = tab.id === activeTab.id;
          return (
            <div
              key={`${tab.id}-${tab.reloadKey}`}
              className={
                isVisible
                  ? tab.view === "home"
                    ? "block h-full w-full px-4 md:px-6 py-2"
                    : "block h-full px-4 md:px-6 py-3 mx-auto w-full max-w-7xl"
                  : "hidden"
              }
            >
              {tab.view === "home" && (
                <HomeShowcase
                  onSelectView={(view, opts) => openOrSwitchView(view, opts)}
                  onSearch={runSearchQuery}
                  onOpenTools={() => setToolsDrawerOpen(true)}
                />
              )}

              {tab.view === "search" && tab.query && (
                <SearchResultsView
                  key={`${tab.query}-${tab.reloadKey}`}
                  query={tab.query}
                  onSearch={runSearchQuery}
                  onOpenTool={(view, opts) => openOrSwitchView(view, opts)}
                />
              )}

              {tab.view === "arena" && <LiveConsole />}

              {tab.view === "shield" && (
                <RedShield
                  initialMode={
                    (tab.subMode as "code" | "dependencies" | "url" | "github" | undefined) ??
                    "code"
                  }
                  initialTarget={tab.target ?? ""}
                />
              )}

              {tab.view === "eye" && <RedEye />}

              {tab.view === "gold" && (
                <RedGold
                  initialMode={(tab.subMode as "url" | "trace" | undefined) ?? "url"}
                  initialTarget={tab.target ?? ""}
                />
              )}

              {tab.view === "gpt" && (
                <RedGptPanel onNavigate={(v) => openOrSwitchView(v)} />
              )}
            </div>
          );
        })}
      </main>
    </div>
  );
}
