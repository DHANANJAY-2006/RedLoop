"use client";

import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";
import { AppView, HomeShowcase, SHOWCASE_MODULES } from "./HomeShowcase";
import { LiveConsole } from "./LiveConsole";
import { RedEye } from "./RedEye";
import { RedGold } from "./RedGold";
import { RedGptPanel } from "./RedGptPanel";
import { RedShield } from "./RedShield";
import { RevealSection } from "./RevealSection";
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
    heading: "01 · Purple-Team Sim",
    items: [
      { id: "arena", label: "Red-Arena", badge: "LIVE SIM", view: "arena", live: true },
    ],
  },
  {
    heading: "02 · Vulnerability Analysis",
    items: [
      { id: "shield-code", label: "Code Audit (SAST)", badge: "SAST", view: "shield", subMode: "code", live: true },
      { id: "shield-deps", label: "Dependencies (OSV)", badge: "CVE", view: "shield", subMode: "dependencies", live: true },
      { id: "shield-url", label: "Live Probe (HTTP/TLS)", badge: "DAST", view: "shield", subMode: "url", live: true },
      { id: "shield-gh", label: "GitHub Audit", badge: "CI/CD", view: "shield", subMode: "github", live: true },
    ],
  },
  {
    heading: "03 · Digital Forensics",
    items: [
      { id: "eye", label: "Red-Eye Forensics", badge: "DFIR", view: "eye", live: true },
    ],
  },
  {
    heading: "04 · Web Boundary Intel",
    items: [
      { id: "gold-url", label: "Live URL Crawler", badge: "CRAWL", view: "gold", subMode: "url", live: true },
      { id: "gold-trace", label: "HAR / Log Modeler", badge: "SYNTRIX", view: "gold", subMode: "trace", live: true },
    ],
  },
  {
    heading: "05 · AI Security Copilot",
    items: [
      { id: "gpt", label: "Red-GPT Assistant", badge: "WIP", view: "gpt", live: false },
    ],
  },
];

function detectOmniboxHint(raw: string): string {
  const q = raw.trim();
  if (!q) return "TOOLS & TECH";
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(q)) return "IPv4 → SHODAN";
  if (/^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i.test(q)) return "CVE → OSV.DEV";
  if (/^([a-fA-F0-9]{32}|[a-fA-F0-9]{64})$/.test(q)) return "HASH → MALWAREBAZAAR";
  if (/^https?:\/\//i.test(q) || (/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(q) && !q.includes("/"))) return "URL → LIVE RECON";
  if (/^(?:https?:\/\/github\.com\/)?[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+/.test(q)) return "GITHUB → AUDIT";
  return "CYBER & TECH INDEX";
}

function formatTabUri(tab: TabEntry): string {
  if (tab.view === "search") return `redloop://search?q=${tab.query ?? ""}`;
  if (tab.view === "home") return "redloop://browser/start";
  return tab.subMode ? `redloop://${tab.view}/${tab.subMode}` : `redloop://${tab.view}`;
}

function formatTitle(view: AppView | "search", subMode?: string | null, query?: string): string {
  if (view === "search") return `Search: ${(query ?? "").slice(0, 18)}`;
  if (view === "home") return "Start Page";
  if (view === "shield" && subMode) {
    const names: Record<string, string> = {
      code: "Shield · Code",
      dependencies: "Shield · Deps",
      url: "Shield · Probe",
      github: "Shield · GitHub",
    };
    return names[subMode] ?? "Red-Shield";
  }
  if (view === "gold" && subMode) {
    return subMode === "url" ? "Gold · URL" : "Gold · Trace";
  }
  const mod = SHOWCASE_MODULES.find((m) => m.id === view);
  return mod?.name ?? "RedLoop";
}

export function SecBrowserShell() {
  const omniboxRef = useRef<HTMLInputElement>(null);
  const nextTabId = useRef(2);

  const [tabs, setTabs] = useState<TabEntry[]>([
    { id: "tab-1", view: "home", title: "Start Page", reloadKey: 0 },
  ]);
  const [activeTabId, setActiveTabId] = useState("tab-1");
  const [historyByTab, setHistoryByTab] = useState<Record<string, { stack: NavSnapshot[]; idx: number }>>({
    "tab-1": { stack: [{ view: "home", title: "Start Page" }], idx: 0 },
  });

  const [toolsOpen, setToolsOpen] = useState(true);
  const [mobileToolsOpen, setMobileToolsOpen] = useState(false);
  const [omniboxText, setOmniboxText] = useState("");
  const [omniboxFocused, setOmniboxFocused] = useState(false);
  const [kernelOnline, setKernelOnline] = useState<boolean | null>(null);
  const [arenaStartedTabs, setArenaStartedTabs] = useState<Record<string, boolean>>({});

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0],
    [tabs, activeTabId],
  );

  const activeUri = formatTabUri(activeTab);

  // Check backend health once on mount for live browser status light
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

  // Global keyboard shortcut: Cmd+K / Ctrl+K or '/' focuses centered upper search bar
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
    setOmniboxText("");
    setOmniboxFocused(false);
    setMobileToolsOpen(false);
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
      setMobileToolsOpen(false);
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

    if (!forceNewTab && tabs.length < 7 && activeTab.view !== view) {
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
      setMobileToolsOpen(false);
      return;
    }

    navigateTab(activeTab.id, {
      view,
      subMode: opts?.subMode,
      target: opts?.target,
    });
  };

  const addNewTab = () => {
    const id = `tab-${nextTabId.current++}`;
    const entry: TabEntry = { id, view: "home", title: "Start Page", reloadKey: 0 };
    setTabs((prev) => [...prev, entry]);
    setHistoryByTab((prev) => ({
      ...prev,
      [id]: { stack: [{ view: "home", title: "Start Page" }], idx: 0 },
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
    // Support direct redloop:// shortcuts typed into omnibox
    if (ql === "redloop://start" || ql === "redloop://home") {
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
      {/* ==================== STICKY KALI-RED BROWSER CHROME ==================== */}
      <header className="sticky top-0 z-40 border-b border-red-950/70 bg-zinc-950/90 backdrop-blur-md shadow-[0_6px_30px_-14px_rgba(220,38,38,0.45)]">
        {/* ROW 1: Tools Trigger + Browser Tab Strip + Kernel Telemetry */}
        <div className="flex items-center gap-2 px-2.5 pt-2 pb-1 border-b border-zinc-900/90 overflow-x-auto">
          {/* Kali Tools Button + Brand */}
          <div className="flex items-center gap-1.5 flex-shrink-0 pr-1">
            <button
              type="button"
              onClick={() => {
                if (typeof window !== "undefined" && window.innerWidth < 1024) {
                  setMobileToolsOpen((o) => !o);
                } else {
                  setToolsOpen((o) => !o);
                }
              }}
              className={[
                "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border font-mono text-[11px] font-semibold transition-all",
                toolsOpen
                  ? "border-red-500/70 bg-red-600/20 text-red-200"
                  : "border-zinc-800 bg-zinc-900/80 text-zinc-300 hover:border-red-500/50",
              ].join(" ")}
              title="Toggle Kali-Red Security Tools Dock"
            >
              <span className="text-red-400">☰</span>
              <span>Tools</span>
            </button>

            <button
              type="button"
              onClick={() => navigateTab(activeTab.id, { view: "home" })}
              className="hidden sm:inline-flex items-center gap-1.5 px-2 py-1 rounded-md hover:bg-zinc-900/80 transition-colors"
              title="RedLoop SecBrowser Start Page"
            >
              <span className="h-2 w-2 rounded-full bg-red-500 pl-logo-dot" />
              <span className="pl-logo text-xs font-bold tracking-[0.2em] uppercase">
                RedLoop
              </span>
            </button>
          </div>

          {/* Open Browser Tabs */}
          <div className="flex items-center gap-1 flex-1 min-w-0 overflow-x-auto">
            {tabs.map((tab) => {
              const active = tab.id === activeTab.id;
              return (
                <div
                  key={tab.id}
                  className={[
                    "group flex items-center gap-1.5 pl-3 pr-2 py-1 rounded-t-lg border-x border-t text-xs font-mono max-w-[175px] flex-shrink-0 transition-all cursor-pointer",
                    active
                      ? "border-red-500/70 bg-zinc-900/95 text-red-100 shadow-[inset_0_2px_0_rgba(239,68,68,0.95)]"
                      : "border-zinc-800/70 bg-zinc-950/60 text-zinc-400 hover:bg-zinc-900/50 hover:text-zinc-200",
                  ].join(" ")}
                  onClick={() => setActiveTabId(tab.id)}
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
                      className="ml-auto px-1 rounded text-zinc-500 hover:text-red-300 hover:bg-red-950/50 text-[11px]"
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
              className="px-2 py-1 rounded-md border border-zinc-800/80 hover:border-red-500/60 text-zinc-400 hover:text-red-200 font-mono text-xs flex-shrink-0"
              title="Open New Browser Tab"
            >
              +
            </button>
          </div>

          {/* Right Live Kernel Telemetry */}
          <div className="hidden md:flex items-center gap-2 flex-shrink-0 font-mono text-[10px]">
            <span className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900/80 text-zinc-400">
              SSRF GUARD
            </span>
            <span
              className={[
                "inline-flex items-center gap-1.5 px-2 py-0.5 rounded border",
                kernelOnline === true
                  ? "border-emerald-900/80 bg-emerald-950/40 text-emerald-300"
                  : kernelOnline === false
                  ? "border-rose-900/80 bg-rose-950/40 text-rose-300"
                  : "border-zinc-800 bg-zinc-900/70 text-zinc-400",
              ].join(" ")}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  kernelOnline === true
                    ? "bg-emerald-400"
                    : kernelOnline === false
                    ? "bg-rose-400"
                    : "bg-amber-400 animate-pulse"
                }`}
              />
              {kernelOnline === true
                ? "KERNEL: ONLINE"
                : kernelOnline === false
                ? "KERNEL: OFFLINE"
                : "KERNEL: SYNC"}
            </span>
          </div>
        </div>

        {/* ROW 2: Navigation Buttons + CENTERED UPPER SEARCH / OMNIBOX BAR */}
        <div className="flex items-center gap-2.5 px-3 py-2 border-b border-zinc-900/80">
          {/* Browser Back / Forward / Reload / Home */}
          <div className="flex items-center gap-1 flex-shrink-0 font-mono text-xs">
            <button
              type="button"
              onClick={goBack}
              disabled={!canBack}
              className="h-7 w-7 rounded-md border border-zinc-800 bg-zinc-900/70 hover:border-red-500/60 disabled:opacity-30 flex items-center justify-center text-zinc-300"
              title="Back"
            >
              ←
            </button>
            <button
              type="button"
              onClick={goForward}
              disabled={!canForward}
              className="h-7 w-7 rounded-md border border-zinc-800 bg-zinc-900/70 hover:border-red-500/60 disabled:opacity-30 flex items-center justify-center text-zinc-300"
              title="Forward"
            >
              →
            </button>
            <button
              type="button"
              onClick={reloadActiveTab}
              className="h-7 w-7 rounded-md border border-zinc-800 bg-zinc-900/70 hover:border-red-500/60 flex items-center justify-center text-zinc-300"
              title="Reload active tab"
            >
              ↻
            </button>
            <button
              type="button"
              onClick={() => navigateTab(activeTab.id, { view: "home" })}
              className="h-7 w-7 rounded-md border border-zinc-800 bg-zinc-900/70 hover:border-red-500/60 flex items-center justify-center text-zinc-300"
              title="Browser Start Page"
            >
              ⌂
            </button>
          </div>

          {/* CENTER UPPER SEARCH & ADDRESS BAR */}
          <div className="relative flex-1 max-w-3xl mx-auto">
            <form
              onSubmit={handleOmniboxSubmit}
              className="flex items-center rounded-lg border border-red-900/60 bg-zinc-900/90 focus-within:border-red-500 focus-within:shadow-[0_0_24px_-8px_rgba(239,68,68,0.85)] px-2.5 py-1 transition-all"
            >
              <span
                className="font-mono text-[11px] text-emerald-400 mr-2 select-none"
                title="Encrypted Cyber Browser Scope"
              >
                🔒
              </span>

              <input
                ref={omniboxRef}
                value={omniboxText}
                onFocus={() => setOmniboxFocused(true)}
                onBlur={() => window.setTimeout(() => setOmniboxFocused(false), 160)}
                onChange={(e) => setOmniboxText(e.target.value)}
                placeholder={`${activeUri}   —   Search cyber tools, technology, CVEs, IPs, GitHub repos, or https:// URLs  (Ctrl+K)`}
                className="flex-1 bg-transparent font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none min-w-0"
              />

              {omniboxText && (
                <button
                  type="button"
                  onClick={() => setOmniboxText("")}
                  className="px-1.5 text-zinc-500 hover:text-zinc-200 font-mono text-xs"
                  aria-label="Clear search"
                >
                  ×
                </button>
              )}

              <span className="hidden sm:inline-block mx-2 px-1.5 py-0.5 rounded border border-red-900/50 bg-red-950/35 font-mono text-[9px] uppercase tracking-wider text-red-300">
                {detectOmniboxHint(omniboxText)}
              </span>

              <button
                type="submit"
                className="px-3 py-1 rounded bg-red-600 hover:bg-red-500 text-[11px] font-semibold text-white transition-colors flex-shrink-0"
              >
                Search
              </button>
            </form>

            {/* Live Omnibox Suggestions Dropdown */}
            {omniboxFocused && (
              <div className="absolute left-0 right-0 mt-1.5 rounded-xl border border-red-900/60 bg-zinc-950/95 backdrop-blur-md shadow-[0_18px_40px_-10px_rgba(0,0,0,0.9)] p-2 z-50 space-y-1.5">
                <div className="flex items-center justify-between px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  <span>
                    {omniboxText.trim()
                      ? `Press Enter to search Cyber Index for "${omniboxText.trim()}"`
                      : "Quick Launch RedLoop Tools & Threat Queries"}
                  </span>
                  <span className="text-red-400">Tools &amp; Tech Only</span>
                </div>

                {matchingQuickTools.slice(0, 4).map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onMouseDown={() => openOrSwitchView(m.id)}
                    className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg hover:bg-red-500/10 text-left transition-colors"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-xs font-semibold text-zinc-100 mr-2">
                        {m.name}
                      </span>
                      <span className="text-[11px] text-zinc-400 truncate">
                        {m.subtitle}
                      </span>
                    </div>
                    <span className="font-mono text-[10px] text-red-400 flex-shrink-0">
                      Launch →
                    </span>
                  </button>
                ))}

                {!omniboxText.trim() && (
                  <div className="flex flex-wrap gap-1.5 px-2 pt-1 border-t border-zinc-900 font-mono text-[10px]">
                    {["1.1.1.1", "pallets/flask", "GHSA-29mw-wpgm-hmr9", "https://example.com", "SQL Injection"].map(
                      (ex) => (
                        <button
                          key={ex}
                          type="button"
                          onMouseDown={() => runSearchQuery(ex)}
                          className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-red-500/60"
                        >
                          Search: {ex}
                        </button>
                      ),
                    )}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="hidden lg:flex items-center gap-1.5 flex-shrink-0 font-mono text-[10px] text-zinc-500">
            <span>TABS: {tabs.length}</span>
          </div>
        </div>

        {/* ROW 3: Browser Quick Bookmarks Strip */}
        <div className="flex items-center gap-1.5 px-3 py-1 bg-zinc-950/75 overflow-x-auto font-mono text-[11px]">
          <span className="text-[10px] uppercase tracking-wider text-zinc-600 mr-1 flex-shrink-0">
            Bookmarks:
          </span>
          <button
            type="button"
            onClick={() => navigateTab(activeTab.id, { view: "home" })}
            className="px-2 py-0.5 rounded hover:bg-zinc-900 text-zinc-400 hover:text-red-200 flex-shrink-0"
          >
            ⌂ Start
          </button>
          {SHOWCASE_MODULES.map((m) => (
            <button
              key={m.id}
              type="button"
              onClick={() => openOrSwitchView(m.id)}
              className={[
                "px-2 py-0.5 rounded flex-shrink-0 transition-colors",
                activeTab.view === m.id
                  ? "bg-red-500/15 text-red-200 border border-red-500/40"
                  : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100",
              ].join(" ")}
            >
              {m.num} · {m.name}
            </button>
          ))}
        </div>
      </header>

      {/* ==================== KALI-STYLE LEFT TOOLS DOCK + BROWSER VIEWPORT ==================== */}
      <div className="flex-1 flex min-h-0 relative">
        {/* Desktop Persistent Collapsible Left Tools Dock */}
        {toolsOpen && (
          <aside className="hidden lg:flex w-64 flex-shrink-0 flex-col border-r border-red-950/60 bg-zinc-950/85 backdrop-blur-md">
            <div className="px-4 py-3 border-b border-zinc-900 flex items-center justify-between">
              <div className="font-mono text-[11px] uppercase tracking-[0.2em] text-red-400 font-semibold">
                Kali-Red Toolset
              </div>
              <span className="font-mono text-[10px] text-zinc-500">9 Tools</span>
            </div>

            <nav className="flex-1 overflow-y-auto p-3 space-y-4">
              {KALI_TOOL_GROUPS.map((grp) => (
                <div key={grp.heading} className="space-y-1">
                  <div className="px-2 font-mono text-[10px] uppercase tracking-widest text-zinc-500">
                    {grp.heading}
                  </div>
                  {grp.items.map((item) => {
                    const isSelected =
                      activeTab.view === item.view &&
                      (!item.subMode || !activeTab.subMode || activeTab.subMode === item.subMode);
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() =>
                          openOrSwitchView(item.view, { subMode: item.subMode ?? null })
                        }
                        className={[
                          "w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg border text-left transition-all",
                          isSelected
                            ? "border-red-500/70 bg-red-500/10 text-red-100 shadow-[0_0_16px_-8px_rgba(239,68,68,0.8)]"
                            : "border-transparent hover:border-zinc-800 hover:bg-zinc-900/70 text-zinc-300",
                        ].join(" ")}
                      >
                        <span className="text-xs font-medium truncate">{item.label}</span>
                        <span
                          className={[
                            "px-1.5 py-0.5 rounded font-mono text-[9px] uppercase flex-shrink-0",
                            item.live === false
                              ? "bg-amber-500/15 text-amber-300"
                              : "bg-red-500/15 text-red-300",
                          ].join(" ")}
                        >
                          {item.badge}
                        </span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>

            <div className="p-3 border-t border-zinc-900 font-mono text-[10px] text-zinc-500 space-y-1">
              <div className="flex items-center justify-between">
                <span>SEARCH ENGINE</span>
                <span className="text-red-400">CYBER / TECH</span>
              </div>
              <div>Active URI: {activeUri}</div>
            </div>
          </aside>
        )}

        {/* Mobile Drawer Tools Menu */}
        {mobileToolsOpen && (
          <div className="lg:hidden fixed inset-0 z-50 flex">
            <aside className="w-72 bg-zinc-950 border-r border-red-900/70 p-3 flex flex-col overflow-y-auto space-y-4">
              <div className="flex items-center justify-between border-b border-zinc-800 pb-2">
                <span className="font-mono text-xs uppercase tracking-widest text-red-400 font-semibold">
                  RedLoop Tools Menu
                </span>
                <button
                  type="button"
                  onClick={() => setMobileToolsOpen(false)}
                  className="px-2 py-1 text-xs font-mono text-zinc-400"
                >
                  Close ×
                </button>
              </div>
              {KALI_TOOL_GROUPS.map((grp) => (
                <div key={grp.heading} className="space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-widest text-zinc-500">
                    {grp.heading}
                  </div>
                  {grp.items.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() =>
                        openOrSwitchView(item.view, { subMode: item.subMode ?? null })
                      }
                      className="w-full flex items-center justify-between px-2.5 py-2 rounded-md border border-zinc-800/70 bg-zinc-900/50 text-xs text-zinc-200"
                    >
                      <span>{item.label}</span>
                      <span className="font-mono text-[10px] text-red-300">{item.badge}</span>
                    </button>
                  ))}
                </div>
              ))}
            </aside>
            <div
              className="flex-1 bg-black/60"
              onClick={() => setMobileToolsOpen(false)}
            />
          </div>
        )}

        {/* MAIN BROWSER CONTENT VIEWPORT (Preserves State Across Open Tabs) */}
        <main className="flex-1 min-w-0 flex flex-col">
          <div className="flex-1 px-4 md:px-6 py-4 mx-auto w-full max-w-7xl">
            {tabs.map((tab) => {
              const isVisible = tab.id === activeTab.id;
              return (
                <div
                  key={`${tab.id}-${tab.reloadKey}`}
                  className={isVisible ? "block h-full" : "hidden"}
                >
                  {tab.view === "home" && (
                    <HomeShowcase
                      onSelectView={(view, opts) => openOrSwitchView(view, opts)}
                      onSearch={runSearchQuery}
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

                  {tab.view === "arena" && (
                    <div className="space-y-8">
                      <LiveConsole
                        onStart={() =>
                          setArenaStartedTabs((prev) => ({ ...prev, [tab.id]: true }))
                        }
                      />
                      {arenaStartedTabs[tab.id] && (
                        <section className="px-2 py-6 border-t border-zinc-900 max-w-4xl mx-auto">
                          <RevealSection title="How Red-Arena Works">
                            <p className="text-sm text-zinc-400 leading-relaxed">
                              Red attacks the sandboxed Flask target (/t) → Target logs structured JSON → Blue reads logs and authors a Sigma YAML rule → Verifier grades True Positives and False Positives across 200 benign traffic entries.
                            </p>
                          </RevealSection>
                        </section>
                      )}
                    </div>
                  )}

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
          </div>

          {/* Slim Bottom Browser Status Bar */}
          <footer className="border-t border-red-950/60 bg-zinc-950/85 px-4 py-1.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-zinc-500">
            <div className="flex items-center gap-3">
              <span className="text-red-400">REDLOOP SECBROWSER</span>
              <span>URI: {activeUri}</span>
            </div>
            <div>TLS 1.3 · SSRF Guard Enforced · Strict Cyber &amp; Tech Search Scope</div>
          </footer>
        </main>
      </div>
    </div>
  );
}
