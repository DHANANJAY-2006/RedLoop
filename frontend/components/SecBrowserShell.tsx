"use client";

import dynamic from "next/dynamic";
import { FormEvent, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  DesktopCookieSummary,
  DesktopDownloadEvent,
  DesktopShieldSettings,
  getDesktopBridge,
} from "@/lib/desktopBridge";
import {
  ActivePageAudit,
  CapturedTrafficEvent,
  pushHttpHistory,
  updateFindingsContext,
} from "@/lib/findingsStore";
import {
  ingestHttpEventForPassiveAudit,
  pushInterceptRequest,
  pushWsEvent,
  sendItemToRepeater,
  setInspectorNavigation,
} from "@/lib/inspectorStore";
import { API_BASE } from "@/lib/useCampaign";
import { AppView, HomeShowcase, SHOWCASE_MODULES } from "./HomeShowcase";

type BookmarkItem = {
  id: string;
  title: string;
  url: string;
};

const BOOKMARKS_KEY = "redloop.bookmarks.v1";

function decodeOmniboxQuick(raw: string): { kind: string; preview: string } | null {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("b64:")) {
    const val = trimmed.slice(4).trim();
    if (!val) return null;
    try {
      const normalized = val.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      const decoded = atob(padded);
      return { kind: "Base64 Decoded", preview: decoded.slice(0, 260) };
    } catch {
      return { kind: "Base64", preview: "Invalid Base64 input" };
    }
  }
  if (lower.startsWith("jwt:") || /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(trimmed)) {
    const token = lower.startsWith("jwt:") ? trimmed.slice(4).trim() : trimmed;
    const parts = token.split(".");
    if (parts.length < 2) return null;
    try {
      const dec = (seg: string) => {
        const b = seg.replace(/-/g, "+").replace(/_/g, "/");
        return atob(b + "=".repeat((4 - (b.length % 4)) % 4));
      };
      const hdr = JSON.parse(dec(parts[0]));
      const pay = JSON.parse(dec(parts[1]));
      return {
        kind: "JWT Claims",
        preview: `alg=${hdr.alg ?? "?"} · sub=${pay.sub ?? "—"} · exp=${pay.exp ?? "—"} · ${JSON.stringify(pay).slice(0, 180)}`,
      };
    } catch {
      return { kind: "JWT", preview: "Unable to parse JWT segments" };
    }
  }
  return null;
}

const ToolLoadingFallback = () => (
  <div className="max-w-4xl mx-auto py-12 space-y-3">
    <div className="text-xs font-mono text-zinc-400 animate-pulse">
      Loading workspace engine...
    </div>
    <div className="h-28 rounded-xl bg-zinc-900/60 animate-pulse" />
  </div>
);

const LiveConsole = dynamic(
  () => import("./LiveConsole").then((m) => m.LiveConsole),
  { ssr: false, loading: ToolLoadingFallback },
);
const RedShield = dynamic(
  () => import("./RedShield").then((m) => m.RedShield),
  { ssr: false, loading: ToolLoadingFallback },
);
const RedEye = dynamic(
  () => import("./RedEye").then((m) => m.RedEye),
  { ssr: false, loading: ToolLoadingFallback },
);
const RedGold = dynamic(
  () => import("./RedGold").then((m) => m.RedGold),
  { ssr: false, loading: ToolLoadingFallback },
);
const SecurityCopilot = dynamic(
  () => import("./SecurityCopilot").then((m) => m.SecurityCopilot),
  { ssr: false, loading: ToolLoadingFallback },
);
const SearchResultsView = dynamic(
  () => import("./SearchResultsView").then((m) => m.SearchResultsView),
  { ssr: false, loading: ToolLoadingFallback },
);
const WebInspector = dynamic(
  () => import("./WebInspector").then((m) => m.WebInspector),
  { ssr: false, loading: ToolLoadingFallback },
);

type TabEntry = {
  id: string;
  view: AppView | "search" | "web";
  title: string;
  subMode?: string | null;
  target?: string;
  query?: string;
  url?: string;
  isolated?: boolean;
  canGoBack?: boolean;
  canGoForward?: boolean;
  isLoading?: boolean;
  reloadKey: number;
};

type NavSnapshot = {
  view: AppView | "search" | "web";
  title: string;
  subMode?: string | null;
  target?: string;
  query?: string;
  url?: string;
};

type ToolMenuGroup = {
  heading: string;
  items: {
    id: string;
    label: string;
    badge: string;
    view: AppView;
    subMode?: string | null;
  }[];
};

const TOOL_GROUPS: ToolMenuGroup[] = [
  {
    heading: "01 · Detection & Purple Lab",
    items: [
      { id: "arena", label: "Detection Lab", badge: "SIM", view: "arena" },
    ],
  },
  {
    heading: "02 · AppSec Scanner",
    items: [
      { id: "shield-code", label: "Code Audit", badge: "SAST", view: "shield", subMode: "code" },
      { id: "shield-deps", label: "Dependencies", badge: "OSV", view: "shield", subMode: "dependencies" },
      { id: "shield-url", label: "Live Probe", badge: "HTTP", view: "shield", subMode: "url" },
      { id: "shield-gh", label: "GitHub Audit", badge: "CI", view: "shield", subMode: "github" },
    ],
  },
  {
    heading: "03 · Digital Forensics",
    items: [
      { id: "eye", label: "Forensics Lab", badge: "DFIR", view: "eye" },
    ],
  },
  {
    heading: "04 · Traffic & Boundary Intel",
    items: [
      { id: "gold-url", label: "Live URL Crawl", badge: "CRAWL", view: "gold", subMode: "url" },
      { id: "gold-trace", label: "Traffic & Log Model", badge: "TRACE", view: "gold", subMode: "trace" },
    ],
  },
  {
    heading: "05 · Web Proxy & Inspector",
    items: [
      { id: "insp-dashboard", label: "Dashboard & Overview", badge: "DASH", view: "inspector", subMode: "dashboard" },
      { id: "insp-target", label: "Target Site Map & Scope", badge: "SCOPE", view: "inspector", subMode: "target" },
      { id: "insp-intercept", label: "Proxy Intercept", badge: "PAUSE", view: "inspector", subMode: "intercept" },
      { id: "insp-history", label: "HTTP & WS History", badge: "PROXY", view: "inspector", subMode: "history" },
      { id: "insp-matchreplace", label: "Match & Replace", badge: "RULE", view: "inspector", subMode: "matchreplace" },
      { id: "insp-audit", label: "Passive Audit", badge: "AUDIT", view: "inspector", subMode: "audit" },
      { id: "insp-repeater", label: "Repeater", badge: "HTTP", view: "inspector", subMode: "repeater" },
      { id: "insp-decoder", label: "Decoder / Hasher", badge: "ENC", view: "inspector", subMode: "decoder" },
      { id: "insp-comparer", label: "Comparer (Diff)", badge: "DIFF", view: "inspector", subMode: "comparer" },
      { id: "insp-sequencer", label: "Token Sequencer", badge: "BITS", view: "inspector", subMode: "sequencer" },
      { id: "insp-logger", label: "Event & Traffic Logger", badge: "LOG", view: "inspector", subMode: "logger" },
      { id: "insp-organizer", label: "Organizer", badge: "NOTES", view: "inspector", subMode: "organizer" },
      { id: "insp-rules", label: "Custom Passive Rules", badge: "REGEX", view: "inspector", subMode: "rules" },
    ],
  },
  {
    heading: "06 · AI Assistant",
    items: [
      { id: "gpt", label: "Security Copilot", badge: "LIVE", view: "gpt" },
    ],
  },
];

const GRADE_STYLE: Record<ActivePageAudit["grade"], string> = {
  A: "border-emerald-500/50 bg-emerald-500/15 text-emerald-300",
  B: "border-sky-500/50 bg-sky-500/15 text-sky-300",
  C: "border-amber-500/50 bg-amber-500/15 text-amber-300",
  D: "border-orange-500/50 bg-orange-500/15 text-orange-300",
  F: "border-rose-500/50 bg-rose-500/15 text-rose-300",
};

function formatTabUri(tab: TabEntry): string {
  if (tab.view === "web") return tab.url ?? "";
  if (tab.view === "search") {
    const q = tab.query ?? "";
    if (/^https?:\/\//i.test(q)) return q;
    return `redloop://search?q=${q}`;
  }
  if (tab.view === "home") return "";
  return tab.subMode ? `redloop://${tab.view}/${tab.subMode}` : `redloop://${tab.view}`;
}

function formatTitle(
  view: AppView | "search" | "web",
  subMode?: string | null,
  query?: string,
  url?: string,
): string {
  if (view === "web" && url) {
    try {
      return new URL(url).hostname.replace(/^www\./, "") || "Web Tab";
    } catch {
      return url.slice(0, 22);
    }
  }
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
    return names[subMode] ?? "AppSec Scanner";
  }
  if (view === "gold" && subMode) {
    return subMode === "url" ? "URL Crawl" : "Traffic Model";
  }
  if (view === "inspector") {
    const names: Record<string, string> = {
      dashboard: "Inspector Dashboard",
      target: "Target & Scope",
      sitemap: "Target & Scope",
      intercept: "Proxy Intercept",
      history: "HTTP History",
      websockets: "WebSockets",
      matchreplace: "Match & Replace",
      audit: "Passive Audit",
      repeater: "Repeater",
      decoder: "Decoder",
      comparer: "Comparer",
      sequencer: "Sequencer",
      logger: "Logger",
      organizer: "Organizer",
      rules: "Passive Rules",
    };
    return (subMode && names[subMode]) || "Web Proxy & Inspector";
  }
  const mod = SHOWCASE_MODULES.find((m) => m.id === view);
  return mod?.name ?? "RedLoop";
}

export function SecBrowserShell() {
  const headerRef = useRef<HTMLElement>(null);
  const omniboxRef = useRef<HTMLInputElement>(null);
  const nextTabId = useRef(2);

  const [tabs, setTabs] = useState<TabEntry[]>([
    { id: "tab-1", view: "home", title: "New Tab", reloadKey: 0 },
  ]);
  const [activeTabId, setActiveTabId] = useState("tab-1");
  const [historyByTab, setHistoryByTab] = useState<Record<string, { stack: NavSnapshot[]; idx: number }>>({
    "tab-1": { stack: [{ view: "home", title: "New Tab" }], idx: 0 },
  });

  const [toolsDrawerOpen, setToolsDrawerOpen] = useState(false);
  const [omniboxText, setOmniboxText] = useState("");
  const [omniboxFocused, setOmniboxFocused] = useState(false);
  const [kernelOnline, setKernelOnline] = useState<boolean | null>(null);

  // Desktop Chromium Engine State
  const isDesktop = useSyncExternalStore(
    () => () => {},
    () => Boolean(getDesktopBridge()),
    () => false,
  );
  const [captureEnabled, setCaptureEnabled] = useState(false);
  const [capturedTraffic, setCapturedTraffic] = useState<CapturedTrafficEvent[]>([]);
  const [shieldSettings, setShieldSettings] = useState<DesktopShieldSettings>({
    blockTrackers: true,
    httpsOnly: true,
    stripReferer: true,
    uaProfile: "default",
  });
  const [shieldMenuOpen, setShieldMenuOpen] = useState(false);
  const [blockedTrackerCount, setBlockedTrackerCount] = useState(0);
  const [blockedPermissionCount, setBlockedPermissionCount] = useState(0);
  const [proxyMode, setProxyMode] = useState<"direct" | "tor" | "custom">("direct");
  const [proxyMenuOpen, setProxyMenuOpen] = useState(false);
  const [customProxyInput, setCustomProxyInput] = useState("127.0.0.1:8081");
  const [auditsByTab, setAuditsByTab] = useState<Record<string, ActivePageAudit>>({});
  const [cookieSummary, setCookieSummary] = useState<DesktopCookieSummary | null>(null);
  const [auditPopoverOpen, setAuditPopoverOpen] = useState(false);
  const [latestDownload, setLatestDownload] = useState<DesktopDownloadEvent | null>(null);
  const [bookmarks, setBookmarks] = useState<BookmarkItem[]>(() => {
    if (typeof window === "undefined") return [];
    try {
      const raw = window.localStorage.getItem(BOOKMARKS_KEY);
      return raw ? (JSON.parse(raw) as BookmarkItem[]) : [];
    } catch {
      return [];
    }
  });
  const [bookmarksBarVisible, setBookmarksBarVisible] = useState(true);

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0],
    [tabs, activeTabId],
  );
  const activeUri = formatTabUri(activeTab);
  const activeAudit = auditsByTab[activeTab.id] ?? null;

  useEffect(() => {
    let active = true;
    const pollHealth = () => {
      fetch(`${API_BASE}/api/health`)
        .then((r) => {
          if (active) setKernelOnline(r.ok);
        })
        .catch(() => {
          if (active) setKernelOnline(false);
        });
    };
    pollHealth();
    const timer = window.setInterval(pollHealth, 3000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  const activeTabIdRef = useRef(activeTabId);
  const omniboxFocusedRef = useRef(omniboxFocused);
  useEffect(() => {
    activeTabIdRef.current = activeTabId;
    omniboxFocusedRef.current = omniboxFocused;
  }, [activeTabId, omniboxFocused]);

  // Wire Electron Desktop events once (navigation updates, live header audits, live traffic capture)
  useEffect(() => {
    const bridge = getDesktopBridge();
    if (!bridge) return;

    const unsubTab = bridge.onTabState((ev) => {
      setTabs((prev) =>
        prev.map((t) =>
          t.id === ev.tabId
            ? {
                ...t,
                url: ev.url || t.url,
                title: ev.title ? ev.title.slice(0, 24) : t.title,
                canGoBack: ev.canGoBack,
                canGoForward: ev.canGoForward,
                isLoading: ev.isLoading,
              }
            : t,
        ),
      );
      if (ev.tabId === activeTabIdRef.current && ev.url && !omniboxFocusedRef.current) {
        setOmniboxText(ev.url);
      }
    });

    const unsubAudit = bridge.onPageAudit((ev) => {
      setAuditsByTab((prev) => ({ ...prev, [ev.tabId]: ev }));
      if (ev.tabId === activeTabIdRef.current) {
        updateFindingsContext({ activePage: ev });
      }
    });

    const unsubTraffic = bridge.onTrafficEvent((ev) => {
      setCapturedTraffic((prev) => [...prev.slice(-249), ev]);
    });

    const unsubTrackers = bridge.onTrackerCount((cnt) => {
      setBlockedTrackerCount(cnt);
    });

    const unsubPerms = bridge.onBlockedPermission((info) => {
      setBlockedPermissionCount(info.count);
    });

    const unsubDownload = bridge.onDownloadEvent((ev) => {
      setLatestDownload(ev);
    });

    const unsubHttp = bridge.onHttpHistory((ev) => {
      pushHttpHistory(ev);
      ingestHttpEventForPassiveAudit(ev);
    });

    const unsubIntercept = bridge.onInterceptRequest((req) => {
      pushInterceptRequest(req);
    });

    const unsubWs = bridge.onWebSocketEvent((ev) => {
      pushWsEvent(ev);
    });

    const unsubNewTab = bridge.onOpenNewTab((req) => {
      const id = `tab-${nextTabId.current++}`;
      const title = formatTitle("web", null, undefined, req.url);
      const entry: TabEntry = {
        id,
        view: "web",
        title,
        url: req.url,
        isolated: Boolean(req.isolated),
        reloadKey: 0,
      };
      setTabs((prev) => [...prev, entry]);
      setHistoryByTab((prev) => ({
        ...prev,
        [id]: { stack: [{ view: "web", title, url: req.url }], idx: 0 },
      }));
      setActiveTabId(id);
      setOmniboxText(req.url);
      bridge.navigateTab(id, req.url, Boolean(req.isolated));
    });

    return () => {
      unsubTab();
      unsubAudit();
      unsubTraffic();
      unsubTrackers();
      unsubPerms();
      unsubDownload();
      unsubHttp();
      unsubIntercept();
      unsubWs();
      unsubNewTab();
    };
  }, []);

  // Keep Electron WebContentsView visibility & bounds synced with active tab and overlays
  useEffect(() => {
    const bridge = getDesktopBridge();
    if (!bridge) return;
    const h = headerRef.current?.getBoundingClientRect().height ?? 86;
    bridge.setActiveView({
      tabId: activeTab.id,
      isWebTab: activeTab.view === "web",
      overlayOpen:
        toolsDrawerOpen ||
        omniboxFocused ||
        auditPopoverOpen ||
        proxyMenuOpen ||
        shieldMenuOpen,
      headerHeight: h,
    });
    if (activeTab.view === "web") {
      updateFindingsContext({ activePage: auditsByTab[activeTab.id] ?? null });
    }
  }, [
    activeTab.id,
    activeTab.view,
    toolsDrawerOpen,
    omniboxFocused,
    auditPopoverOpen,
    proxyMenuOpen,
    shieldMenuOpen,
    bookmarks.length,
    bookmarksBarVisible,
    auditsByTab,
  ]);

  // Keyboard shortcuts wired after tab handlers below

  const navigateTab = useCallback(
    (
      tabId: string,
      next: {
        view: AppView | "search" | "web";
        subMode?: string | null;
        target?: string;
        query?: string;
        url?: string;
      },
      pushHistory = true,
    ) => {
      const title = formatTitle(next.view, next.subMode, next.query, next.url);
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
                url: next.url ?? t.url,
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
            url: next.url,
          };
          const nextStack = [...sliced, snap];
          return { ...prev, [tabId]: { stack: nextStack, idx: nextStack.length - 1 } };
        });
      }
      setOmniboxText(
        next.view === "web"
          ? next.url ?? ""
          : next.view === "search"
          ? next.query ?? ""
          : formatTabUri({
              id: tabId,
              view: next.view,
              title,
              subMode: next.subMode,
              query: next.query,
              reloadKey: 0,
            }),
      );
      setOmniboxFocused(false);
      setToolsDrawerOpen(false);
      setAuditPopoverOpen(false);
    },
    [],
  );

  const openExternalUrlInTab = useCallback(
    (rawUrl: string) => {
      const url = rawUrl.trim();
      if (!url) return;
      const bridge = getDesktopBridge();
      navigateTab(activeTab.id, { view: "web", url });
      if (bridge) {
        bridge.navigateTab(activeTab.id, url, Boolean(activeTab.isolated));
      }
    },
    [activeTab.id, activeTab.isolated, navigateTab],
  );

  const syncInspectorRoute = (subMode?: string | null, target?: string) => {
    const s = (subMode || "dashboard").toLowerCase();
    if (s === "target" || s === "sitemap" || s === "scope") {
      setInspectorNavigation("target");
    } else if (s === "intercept") {
      setInspectorNavigation("proxy", "intercept");
    } else if (s === "history") {
      setInspectorNavigation("proxy", "history");
    } else if (s === "websockets") {
      setInspectorNavigation("proxy", "websockets");
    } else if (s === "matchreplace") {
      setInspectorNavigation("proxy", "rules");
    } else if (s === "audit") {
      setInspectorNavigation("audit");
    } else if (s === "repeater") {
      if (target) {
        sendItemToRepeater({ method: "GET", url: target });
      } else {
        setInspectorNavigation("repeater");
      }
    } else if (s === "decoder") {
      setInspectorNavigation("decoder");
    } else if (s === "comparer") {
      setInspectorNavigation("comparer");
    } else if (s === "sequencer") {
      setInspectorNavigation("sequencer");
    } else if (s === "logger") {
      setInspectorNavigation("logger");
    } else if (s === "organizer") {
      setInspectorNavigation("organizer");
    } else if (s === "rules") {
      setInspectorNavigation("rules");
    } else {
      setInspectorNavigation("dashboard");
    }
  };

  const openOrSwitchView = (
    view: AppView,
    opts?: { subMode?: string | null; target?: string; newTab?: boolean },
  ) => {
    const forceNewTab = opts?.newTab ?? false;
    const requestedSubMode = opts?.subMode ?? null;

    if (view === "inspector") {
      syncInspectorRoute(requestedSubMode, opts?.target);
      const existingInsp = !forceNewTab
        ? tabs.find((t) => t.view === "inspector")
        : undefined;
      if (existingInsp) {
        setActiveTabId(existingInsp.id);
        setOmniboxText(formatTabUri(existingInsp));
        setToolsDrawerOpen(false);
        setAuditPopoverOpen(false);
        return;
      }
    }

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
      setAuditPopoverOpen(false);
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
      setAuditPopoverOpen(false);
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
    setAuditPopoverOpen(false);
  };

  const addNewTab = (isolated = false) => {
    const id = `tab-${nextTabId.current++}`;
    const title = isolated ? "Isolated Tab" : "New Tab";
    const entry: TabEntry = {
      id,
      view: "home",
      title,
      isolated,
      reloadKey: 0,
    };
    setTabs((prev) => [...prev, entry]);
    setHistoryByTab((prev) => ({
      ...prev,
      [id]: { stack: [{ view: "home", title }], idx: 0 },
    }));
    setActiveTabId(id);
    setOmniboxText("");
    setAuditPopoverOpen(false);
  };

  const closeTab = (id: string) => {
    if (tabs.length <= 1) return;
    getDesktopBridge()?.closeTab(id);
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
    const bridge = getDesktopBridge();
    if (activeTab.view === "web" && bridge && activeTab.canGoBack) {
      bridge.goBack(activeTab.id);
      return;
    }
    const h = historyByTab[activeTab.id];
    if (!h || h.idx <= 0) return;
    const nextIdx = h.idx - 1;
    const snap = h.stack[nextIdx];
    setHistoryByTab((prev) => ({ ...prev, [activeTab.id]: { ...h, idx: nextIdx } }));
    navigateTab(activeTab.id, snap, false);
    if (snap.view === "web" && snap.url && bridge && snap.url !== activeTab.url) {
      bridge.navigateTab(activeTab.id, snap.url, Boolean(activeTab.isolated));
    }
  };

  const goForward = () => {
    const bridge = getDesktopBridge();
    if (activeTab.view === "web" && bridge && activeTab.canGoForward) {
      bridge.goForward(activeTab.id);
      return;
    }
    const h = historyByTab[activeTab.id];
    if (!h || h.idx >= h.stack.length - 1) return;
    const nextIdx = h.idx + 1;
    const snap = h.stack[nextIdx];
    setHistoryByTab((prev) => ({ ...prev, [activeTab.id]: { ...h, idx: nextIdx } }));
    navigateTab(activeTab.id, snap, false);
    if (snap.view === "web" && snap.url && bridge) {
      bridge.navigateTab(activeTab.id, snap.url, Boolean(activeTab.isolated));
    }
  };

  const reloadActiveTab = () => {
    const bridge = getDesktopBridge();
    if (activeTab.view === "web" && bridge) {
      bridge.reload(activeTab.id);
      return;
    }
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
      const parts = ql.replace("redloop://", "").split("/");
      const mod = parts[0];
      const subMode = parts[1] ?? null;
      if (
        mod === "arena" ||
        mod === "shield" ||
        mod === "eye" ||
        mod === "gold" ||
        mod === "inspector" ||
        mod === "gpt"
      ) {
        if (mod === "inspector") {
          syncInspectorRoute(subMode);
        }
        navigateTab(activeTab.id, { view: mod, subMode });
        return;
      }
    }
    // Direct URL or bare domain opens cleanly without hiding the RedLoop browser bar
    const bareMatch = /^[A-Za-z0-9.-]+\.([A-Za-z]{2,})(?::\d{2,5})?(?:\/.*)?$/.exec(q);
    const nonDomainExts = /^(py|js|ts|tsx|jsx|json|yaml|yml|md|txt|csv|log|pdf|png|jpg|jpeg|gif|svg|css|html|xml|env|lock|toml|ini|sh|bat|ps1|exe|dmg)$/i;
    const looksLikeUrl =
      /^https?:\/\//i.test(q) ||
      (Boolean(bareMatch) && !nonDomainExts.test(bareMatch![1]) && !q.includes(" "));
    if (looksLikeUrl) {
      const fullUrl = /^https?:\/\//i.test(q) ? q : `https://${q}`;
      openExternalUrlInTab(fullUrl);
      return;
    }
    navigateTab(activeTab.id, { view: "search", query: q });
  };

  const handleOmniboxSubmit = (e: FormEvent) => {
    e.preventDefault();
    runSearchQuery(omniboxText);
    omniboxRef.current?.blur();
  };

  const toggleLiveCapture = async () => {
    const bridge = getDesktopBridge();
    const next = !captureEnabled;
    setCaptureEnabled(next);
    if (bridge) {
      await bridge.setCaptureEnabled(next);
    }
  };

  const shortcutsRef = useRef<{
    addNewTab: (iso?: boolean) => void;
    closeActive: () => void;
    reloadActive: () => void;
    switchIdx: (idx: number) => void;
  } | null>(null);

  useEffect(() => {
    shortcutsRef.current = {
      addNewTab: (iso = false) => addNewTab(iso),
      closeActive: () => closeTab(activeTab.id),
      reloadActive: () => reloadActiveTab(),
      switchIdx: (idx: number) => {
        const target = tabs[idx];
        if (target) switchToTab(target);
      },
    };
  });

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      const key = e.key.toLowerCase();
      if (mod && (key === "k" || key === "l")) {
        e.preventDefault();
        omniboxRef.current?.focus();
        omniboxRef.current?.select();
        return;
      }
      if (mod && key === "t") {
        e.preventDefault();
        shortcutsRef.current?.addNewTab(false);
        return;
      }
      if (mod && e.shiftKey && key === "n") {
        e.preventDefault();
        shortcutsRef.current?.addNewTab(true);
        return;
      }
      if (mod && key === "w") {
        e.preventDefault();
        shortcutsRef.current?.closeActive();
        return;
      }
      if (mod && key === "r") {
        e.preventDefault();
        shortcutsRef.current?.reloadActive();
        return;
      }
      if (mod && e.shiftKey && key === "b") {
        e.preventDefault();
        setBookmarksBarVisible((v) => !v);
        return;
      }
      if (mod && /^[1-8]$/.test(key)) {
        e.preventDefault();
        shortcutsRef.current?.switchIdx(Number(key) - 1);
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

  const toggleShieldSetting = async (patch: Partial<DesktopShieldSettings>) => {
    const next = { ...shieldSettings, ...patch };
    setShieldSettings(next);
    const bridge = getDesktopBridge();
    if (bridge) {
      await bridge.setShieldSettings(next);
    }
  };

  const currentBookmarkUrl = activeTab.view === "web" ? activeTab.url ?? "" : activeUri;
  const isBookmarked = Boolean(
    currentBookmarkUrl && bookmarks.some((b) => b.url === currentBookmarkUrl),
  );

  const toggleBookmark = () => {
    if (!currentBookmarkUrl) return;
    setBookmarks((prev) => {
      const exists = prev.some((b) => b.url === currentBookmarkUrl);
      const next = exists
        ? prev.filter((b) => b.url !== currentBookmarkUrl)
        : [
            ...prev,
            {
              id: `bm-${Date.now()}`,
              title: activeTab.title || currentBookmarkUrl,
              url: currentBookmarkUrl,
            },
          ];
      try {
        window.localStorage.setItem(BOOKMARKS_KEY, JSON.stringify(next));
      } catch {
        /* ignore quota */
      }
      return next;
    });
  };

  const quickDecode = useMemo(() => decodeOmniboxQuick(omniboxText), [omniboxText]);

  const applyProxyMode = async (mode: "direct" | "tor" | "custom", rules?: string) => {
    const bridge = getDesktopBridge();
    setProxyMode(mode);
    setProxyMenuOpen(false);
    if (bridge) {
      await bridge.setProxyMode(mode, rules);
    }
  };

  const openAuditPopover = async () => {
    const next = !auditPopoverOpen;
    setAuditPopoverOpen(next);
    setProxyMenuOpen(false);
    setShieldMenuOpen(false);
    const urlToInspect = activeAudit?.url || activeTab.url;
    if (next && urlToInspect) {
      const bridge = getDesktopBridge();
      if (bridge) {
        const res = await bridge.inspectCookies(activeTab.id, urlToInspect);
        setCookieSummary(res);
      }
    }
  };

  const sendCapturedTrafficToAnalyzer = () => {
    if (capturedTraffic.length === 0) return;
    const ndjson = capturedTraffic
      .map((ev) =>
        JSON.stringify({
          ts: ev.ts,
          role: ev.role,
          actor: ev.actor,
          method: ev.method,
          path: ev.path,
          url: ev.url,
          status: ev.status,
          note: ev.note ? `${ev.resourceType}; ${ev.note}` : ev.resourceType,
        }),
      )
      .join("\n");
    updateFindingsContext({ pendingTrafficTrace: ndjson });
    openOrSwitchView("gold", { subMode: "trace" });
  };

  const curHist = historyByTab[activeTab.id];
  const canBack = Boolean(
    (activeTab.view === "web" && activeTab.canGoBack) ||
      (curHist && curHist.idx > 0),
  );
  const canForward = Boolean(
    (activeTab.view === "web" && activeTab.canGoForward) ||
      (curHist && curHist.idx < curHist.stack.length - 1),
  );

  const matchingQuickTools = useMemo(() => {
    const q = omniboxText.trim().toLowerCase();
    if (!q) return SHOWCASE_MODULES;
    return SHOWCASE_MODULES.filter((m) =>
      `${m.name} ${m.kaliCategory} ${m.subtitle}`.toLowerCase().includes(q),
    );
  }, [omniboxText]);

  return (
    <div className="min-h-screen flex flex-col text-zinc-200 overflow-x-hidden">
      {/* ==================== CHROME-MINIMAL 2-ROW TOP FRAME ==================== */}
      <header
        ref={headerRef}
        className="sticky top-0 z-40 bg-zinc-950/95 backdrop-blur-md border-b border-red-950/40 select-none"
      >
        {/* ROW 1: Browser Tab Strip */}
        <div className="flex items-end gap-1 px-2.5 pt-2 h-10 overflow-x-auto">
          {tabs.map((tab) => {
            const active = tab.id === activeTab.id;
            return (
              <div
                key={tab.id}
                onClick={() => switchToTab(tab)}
                className={[
                  "group flex items-center gap-2 pl-3 pr-2 py-1.5 rounded-t-xl text-xs max-w-[200px] flex-shrink-0 cursor-pointer transition-colors",
                  active
                    ? "bg-[#150c10] text-zinc-100 border-t border-x border-red-900/40"
                    : "text-zinc-400 hover:bg-zinc-900/60 hover:text-zinc-200",
                ].join(" ")}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full flex-shrink-0 ${
                    tab.isolated
                      ? "bg-amber-400"
                      : active
                      ? "bg-red-500"
                      : "bg-zinc-600"
                  }`}
                  title={tab.isolated ? "Isolated Ephemeral Sandbox Tab" : undefined}
                />
                <span className="truncate text-[11px]">
                  {tab.isolated ? `[ISO] ${tab.title}` : tab.title}
                </span>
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
            onClick={() => addNewTab(false)}
            className="h-5 px-1.5 mb-1.5 ml-0.5 rounded-md bg-red-500/10 hover:bg-red-500/20 border border-red-500/35 hover:border-red-400/70 text-red-300/90 hover:text-red-200 flex items-center justify-center text-[9.5px] font-mono font-medium leading-none flex-shrink-0 transition-colors whitespace-nowrap"
            title="New Tab"
          >
            + NT
          </button>

          {isDesktop && (
            <button
              type="button"
              onClick={() => addNewTab(true)}
              className="h-5 px-1.5 mb-1.5 rounded-md bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/35 hover:border-amber-400/70 text-amber-300/90 hover:text-amber-200 flex items-center justify-center text-[9.5px] font-mono font-medium leading-none flex-shrink-0 transition-colors whitespace-nowrap"
              title="New Isolated Ephemeral Sandbox Tab (zero shared cookies or storage)"
            >
              + ISO
            </button>
          )}
        </div>

        {/* ROW 2: Symmetric Browser Toolbar */}
        <div className="flex items-center justify-between gap-2 px-3 py-1.5 bg-[#150c10] w-full">
          {/* Left: Tools Button + Nav Arrows */}
          <div className="flex items-center gap-1 flex-shrink-0">
            <button
              type="button"
              onClick={() => {
                setToolsDrawerOpen((o) => !o);
                setAuditPopoverOpen(false);
              }}
              className={[
                "inline-flex items-center gap-1.5 px-2.5 h-8 rounded-full text-xs font-medium transition-colors mr-1",
                toolsDrawerOpen
                  ? "bg-red-600/25 text-red-200 border border-red-500/50"
                  : "text-zinc-300 hover:bg-white/[0.07]",
              ].join(" ")}
              title="Open RedLoop Security Workspaces"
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
              className="h-8 w-8 rounded-full hover:bg-white/[0.08] active:bg-white/[0.12] disabled:opacity-25 disabled:pointer-events-none flex items-center justify-center text-zinc-300 transition-colors"
              title="Back"
              aria-label="Back"
            >
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M15 18l-6-6 6-6" />
              </svg>
            </button>
            <button
              type="button"
              onClick={goForward}
              disabled={!canForward}
              className="h-8 w-8 rounded-full hover:bg-white/[0.08] active:bg-white/[0.12] disabled:opacity-25 disabled:pointer-events-none flex items-center justify-center text-zinc-300 transition-colors"
              title="Forward"
              aria-label="Forward"
            >
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M9 18l6-6-6-6" />
              </svg>
            </button>
            <button
              type="button"
              onClick={reloadActiveTab}
              className="h-8 w-8 rounded-full hover:bg-white/[0.08] active:bg-white/[0.12] flex items-center justify-center text-zinc-300 transition-colors"
              title="Reload"
              aria-label="Reload"
            >
              <svg
                className={`w-3.5 h-3.5 ${activeTab.isLoading ? "animate-spin text-red-400" : ""}`}
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M21 12a9 9 0 1 1-2.64-6.36" />
                <path d="M21 3v6h-6" />
              </svg>
            </button>
            <button
              type="button"
              onClick={() => navigateTab(activeTab.id, { view: "home" })}
              className="hidden sm:flex h-8 w-8 rounded-full hover:bg-white/[0.08] active:bg-white/[0.12] items-center justify-center text-zinc-300 transition-colors"
              title="Home"
              aria-label="Home"
            >
              <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M3 10.5L12 3l9 7.5" />
                <path d="M5 9.5V20a1 1 0 0 0 1 1h4v-6h4v6h4a1 1 0 0 0 1-1V9.5" />
              </svg>
            </button>
          </div>

          {/* CENTER OMNIBOX + LIVE HEADER SECURITY BADGE */}
          <div className="relative flex-1 min-w-[160px] max-w-[580px] mx-auto">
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
                placeholder="Search or enter URL"
                className="flex-1 bg-transparent text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none min-w-0"
              />

              {activeTab.view === "web" && activeAudit && (
                <button
                  type="button"
                  onClick={openAuditPopover}
                  className={`px-2 py-0.5 rounded-full border text-[10px] font-mono font-semibold flex-shrink-0 ${
                    GRADE_STYLE[activeAudit.grade]
                  }`}
                  title="Live HTTP Security & Cookie Audit (click to inspect)"
                >
                  {activeAudit.grade} · {activeAudit.score}
                </button>
              )}

              {currentBookmarkUrl && (
                <button
                  type="button"
                  onClick={toggleBookmark}
                  className={`text-xs px-1 transition-colors flex-shrink-0 ${
                    isBookmarked
                      ? "text-amber-400 hover:text-amber-300"
                      : "text-zinc-500 hover:text-zinc-200"
                  }`}
                  title={isBookmarked ? "Remove Bookmark" : "Bookmark This Page"}
                >
                  {isBookmarked ? "★" : "☆"}
                </button>
              )}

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
                {quickDecode && (
                  <div className="px-3 py-2 rounded-xl border border-red-500/30 bg-red-500/10 space-y-0.5">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-red-300">
                      {quickDecode.kind}
                    </div>
                    <div className="text-[11px] font-mono text-zinc-200 break-all">
                      {quickDecode.preview}
                    </div>
                  </div>
                )}

                {omniboxText.trim() && !quickDecode && (
                  <button
                    type="button"
                    onMouseDown={() => runSearchQuery(omniboxText)}
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl hover:bg-red-500/10 text-left text-xs text-zinc-100"
                  >
                    <span className="text-red-400">🔍</span>
                    <span className="truncate">Open or Search &ldquo;{omniboxText.trim()}&rdquo;</span>
                  </button>
                )}

                {matchingQuickTools.slice(0, 5).map((m) => (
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

            {/* Live Header Audit Popover */}
            {auditPopoverOpen && activeAudit && (
              <div className="absolute right-0 mt-1.5 w-80 sm:w-96 rounded-2xl border border-zinc-800 bg-zinc-950/95 backdrop-blur-xl shadow-2xl p-4 z-50 space-y-3 text-xs">
                <div className="flex items-center justify-between border-b border-zinc-800 pb-2">
                  <div>
                    <div className="font-semibold text-zinc-100">Live Page Header Audit</div>
                    <div className="text-[10px] font-mono text-zinc-500 truncate max-w-[240px]">
                      {activeAudit.url}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full border font-mono text-xs font-semibold ${
                      GRADE_STYLE[activeAudit.grade]
                    }`}
                  >
                    {activeAudit.grade} ({activeAudit.score}/100)
                  </span>
                </div>

                {activeAudit.missingHeaders.length > 0 && (
                  <div>
                    <div className="text-[10px] font-mono uppercase text-zinc-500 mb-1">
                      Missing Headers
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {activeAudit.missingHeaders.map((h) => (
                        <span
                          key={h}
                          className="px-1.5 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-[10px] font-mono text-amber-300"
                        >
                          {h}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {activeAudit.issues.length > 0 && (
                  <ul className="space-y-1 text-[11px] text-zinc-300 list-disc pl-4">
                    {activeAudit.issues.map((iss, i) => (
                      <li key={i}>{iss}</li>
                    ))}
                  </ul>
                )}

                {cookieSummary && (
                  <div className="rounded-lg border border-zinc-800/90 bg-zinc-900/60 p-2.5 space-y-1.5">
                    <div className="flex items-center justify-between text-[10px] font-mono uppercase text-zinc-400">
                      <span>Site Cookies ({cookieSummary.total})</span>
                      <button
                        type="button"
                        onClick={async () => {
                          await getDesktopBridge()?.clearSiteData(activeTab.id, activeAudit.url);
                          setCookieSummary({ total: 0, noHttpOnly: 0, noSecure: 0, noSameSite: 0, cookies: [] });
                        }}
                        className="text-red-400 hover:underline"
                      >
                        Clear Site Data
                      </button>
                    </div>
                    <div className="text-[11px] text-zinc-300 font-mono">
                      Missing HttpOnly: {cookieSummary.noHttpOnly} · Missing Secure: {cookieSummary.noSecure} · Missing SameSite: {cookieSummary.noSameSite}
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap gap-2 pt-1 border-t border-zinc-800">
                  <button
                    type="button"
                    onClick={() =>
                      openOrSwitchView("shield", { subMode: "url", target: activeAudit.url })
                    }
                    className="px-2.5 py-1.5 rounded-lg bg-red-600/20 border border-red-500/40 text-red-200 text-[11px] font-mono hover:bg-red-600/30"
                  >
                    Probe in Scanner →
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      openOrSwitchView("gold", { subMode: "url", target: activeAudit.url })
                    }
                    className="px-2.5 py-1.5 rounded-lg border border-zinc-700 text-zinc-200 text-[11px] font-mono hover:border-red-500/40"
                  >
                    Crawl Boundaries →
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      openOrSwitchView("inspector", { subMode: "repeater", target: activeAudit.url })
                    }
                    className="px-2.5 py-1.5 rounded-lg border border-zinc-700 text-zinc-200 text-[11px] font-mono hover:border-red-500/40"
                  >
                    Repeater →
                  </button>
                  <button
                    type="button"
                    onClick={() => openOrSwitchView("gpt")}
                    className="px-2.5 py-1.5 rounded-lg border border-zinc-700 text-zinc-200 text-[11px] font-mono hover:border-red-500/40"
                  >
                    Ask Copilot →
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Right: Shield + Proxy + Live Capture + DevTools + Engine Status */}
          <div className="relative flex items-center justify-end gap-1.5 flex-shrink-0">
            {isDesktop && (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setShieldMenuOpen((o) => !o);
                    setProxyMenuOpen(false);
                    setAuditPopoverOpen(false);
                  }}
                  className={[
                    "hidden md:inline-flex items-center gap-1 px-2 h-7 rounded-full text-[10px] font-mono border transition-colors",
                    shieldSettings.blockTrackers || shieldSettings.httpsOnly
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                      : "border-zinc-800 bg-zinc-900/70 text-zinc-500 hover:text-zinc-300",
                  ].join(" ")}
                  title="Privacy & Hardening Shield (Trackers, HTTPS-Only, Referrer, User-Agent, Permissions)"
                >
                  <span>Shield</span>
                  {blockedTrackerCount + blockedPermissionCount > 0 && (
                    <span className="text-[9px] opacity-80">
                      {blockedTrackerCount + blockedPermissionCount}
                    </span>
                  )}
                </button>

                {shieldMenuOpen && (
                  <div className="absolute right-0 top-9 w-72 rounded-2xl border border-zinc-800 bg-zinc-950/95 backdrop-blur-xl shadow-2xl p-3.5 z-50 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between border-b border-zinc-800 pb-2">
                      <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-400 font-semibold">
                        Browser Hardening
                      </span>
                      <span className="text-[10px] font-mono text-zinc-500">
                        Blocked: {blockedTrackerCount}T · {blockedPermissionCount}P
                      </span>
                    </div>

                    {(
                      [
                        ["blockTrackers", "Block Trackers & Miners"],
                        ["httpsOnly", "HTTPS-Only Upgrade"],
                        ["stripReferer", "Strip Cross-Site Referer"],
                      ] as const
                    ).map(([key, label]) => (
                      <label
                        key={key}
                        className="flex items-center justify-between cursor-pointer py-0.5 text-zinc-200"
                      >
                        <span className="text-xs">{label}</span>
                        <input
                          type="checkbox"
                          checked={shieldSettings[key]}
                          onChange={(e) => toggleShieldSetting({ [key]: e.target.checked })}
                          className="accent-red-500"
                        />
                      </label>
                    ))}

                    <div className="pt-1.5 border-t border-zinc-800 space-y-1">
                      <div className="text-[10px] font-mono text-zinc-500">User-Agent Profile</div>
                      <div className="grid grid-cols-3 gap-1">
                        {(["default", "hardened", "mobile"] as const).map((p) => (
                          <button
                            key={p}
                            type="button"
                            onClick={() => toggleShieldSetting({ uaProfile: p })}
                            className={`py-1 rounded-lg text-[10px] font-mono capitalize border ${
                              shieldSettings.uaProfile === p
                                ? "border-red-500/60 bg-red-500/15 text-red-200"
                                : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                            }`}
                          >
                            {p}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => {
                    setProxyMenuOpen((o) => !o);
                    setShieldMenuOpen(false);
                    setAuditPopoverOpen(false);
                  }}
                  className={[
                    "hidden md:inline-flex items-center px-2 h-7 rounded-full text-[10px] font-mono border transition-colors",
                    proxyMode !== "direct"
                      ? "border-amber-500/60 bg-amber-500/15 text-amber-200"
                      : "border-zinc-800 bg-zinc-900/70 text-zinc-400 hover:text-zinc-200",
                  ].join(" ")}
                  title="Route browser traffic Direct, via Tor (:9050), or custom HTTP proxy (e.g. Burp/ZAP)"
                >
                  {proxyMode === "direct" ? "Direct" : proxyMode === "tor" ? "Tor" : "Proxy"}
                </button>

                {proxyMenuOpen && (
                  <div className="absolute right-0 top-9 w-64 rounded-2xl border border-zinc-800 bg-zinc-950/95 backdrop-blur-xl shadow-2xl p-3 z-50 space-y-2 text-xs">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                      Network Routing
                    </div>
                    <button
                      type="button"
                      onClick={() => applyProxyMode("direct")}
                      className={`w-full text-left px-2.5 py-1.5 rounded-lg ${
                        proxyMode === "direct" ? "bg-red-500/15 text-red-200" : "hover:bg-white/[0.05] text-zinc-300"
                      }`}
                    >
                      Direct Connection
                    </button>
                    <button
                      type="button"
                      onClick={() => applyProxyMode("tor")}
                      className={`w-full text-left px-2.5 py-1.5 rounded-lg ${
                        proxyMode === "tor" ? "bg-amber-500/15 text-amber-200" : "hover:bg-white/[0.05] text-zinc-300"
                      }`}
                    >
                      Tor SOCKS5 (127.0.0.1:9050)
                    </button>
                    <div className="pt-1 border-t border-zinc-800 space-y-1.5">
                      <div className="text-[10px] font-mono text-zinc-500">Custom Proxy (Burp / ZAP)</div>
                      <div className="flex gap-1.5">
                        <input
                          value={customProxyInput}
                          onChange={(e) => setCustomProxyInput(e.target.value)}
                          className="flex-1 px-2 py-1 rounded border border-zinc-800 bg-zinc-900 text-[11px] font-mono text-zinc-200 focus:outline-none"
                          placeholder="127.0.0.1:8081"
                        />
                        <button
                          type="button"
                          onClick={() => applyProxyMode("custom", customProxyInput)}
                          className="px-2.5 py-1 rounded bg-red-600/30 border border-red-500/40 text-[10px] font-mono text-red-200 hover:bg-red-600/45"
                        >
                          Use
                        </button>
                      </div>
                    </div>
                  </div>
                )}
                <div className="inline-flex items-center gap-1 flex-shrink-0">
                  <button
                    type="button"
                    onClick={toggleLiveCapture}
                    className={[
                      "inline-flex items-center gap-1.5 px-2.5 h-7 rounded-full text-[11px] font-mono border transition-colors whitespace-nowrap",
                      captureEnabled
                        ? "border-red-500/70 bg-red-500/20 text-red-200"
                        : "border-zinc-800 bg-zinc-900/70 text-zinc-400 hover:text-zinc-200",
                    ].join(" ")}
                    title="Toggle live HTTP traffic capture into Traffic Analyzer"
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full flex-shrink-0 ${
                        captureEnabled ? "bg-red-500 animate-pulse" : "bg-zinc-600"
                      }`}
                    />
                    <span>{captureEnabled ? "REC" : "Capture"}</span>
                  </button>

                  {capturedTraffic.length > 0 && (
                    <div className="inline-flex items-center h-7 rounded-full border border-amber-500/50 bg-amber-500/15 overflow-hidden whitespace-nowrap">
                      <button
                        type="button"
                        onClick={sendCapturedTrafficToAnalyzer}
                        className="px-2.5 h-full text-[11px] font-mono text-amber-200 hover:bg-amber-500/25 transition-colors"
                        title="Send captured live HTTP requests straight into Traffic Analyzer"
                      >
                        Analyze ({capturedTraffic.length})
                      </button>
                      <button
                        type="button"
                        onClick={() => setCapturedTraffic([])}
                        className="px-1.5 h-full border-l border-amber-500/30 text-[11px] font-mono text-amber-300/80 hover:text-white hover:bg-amber-500/25 transition-colors"
                        title="Clear captured traffic counter"
                        aria-label="Clear captured traffic"
                      >
                        ×
                      </button>
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => getDesktopBridge()?.toggleDevTools(activeTab.id)}
                  className="hidden sm:inline-flex items-center justify-center px-2 h-7 rounded-full border border-zinc-800 hover:border-zinc-600 text-[10px] font-mono text-zinc-400 hover:text-zinc-200 transition-colors"
                  title="Toggle Chromium DevTools"
                >
                  &lt;/&gt;
                </button>
              </>
            )}

            <span
              className="inline-flex items-center gap-1.5 px-2 h-8 rounded-full text-[11px] font-mono text-zinc-400"
              title="Backend Security Engine Status"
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
              <span className="hidden lg:inline">
                {kernelOnline === true ? "Ready" : kernelOnline === false ? "Offline" : "..."}
              </span>
            </span>
          </div>
        </div>

        {/* ROW 3 (Optional): Bookmarks Bar */}
        {bookmarksBarVisible && bookmarks.length > 0 && (
          <div className="flex items-center gap-1.5 px-3 py-1 bg-[#11090c] border-t border-zinc-900/80 overflow-x-auto text-[11px]">
            {bookmarks.map((bm) => (
              <div
                key={bm.id}
                className="group inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-zinc-900/80 border border-zinc-800/80 hover:border-red-500/40 text-zinc-300 flex-shrink-0"
              >
                <button
                  type="button"
                  onClick={() => runSearchQuery(bm.url)}
                  className="hover:text-white truncate max-w-[140px]"
                  title={bm.url}
                >
                  {bm.title}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const next = bookmarks.filter((x) => x.id !== bm.id);
                    setBookmarks(next);
                    try {
                      window.localStorage.setItem(BOOKMARKS_KEY, JSON.stringify(next));
                    } catch {
                      /* ignore */
                    }
                  }}
                  className="text-zinc-600 hover:text-red-400 text-[10px]"
                  aria-label={`Remove ${bm.title}`}
                >
                  ×
                </button>
              </div>
            ))}
          </div>
        )}
      </header>

      {/* ==================== POPOVER CLICK-OUTSIDE BACKDROP ==================== */}
      {(shieldMenuOpen || proxyMenuOpen || auditPopoverOpen) && (
        <div
          className="fixed inset-0 top-[84px] z-30 bg-black/25"
          onClick={() => {
            setShieldMenuOpen(false);
            setProxyMenuOpen(false);
            setAuditPopoverOpen(false);
          }}
        />
      )}

      {/* ==================== SLIDE-OUT TOOLS DRAWER (On Demand) ==================== */}
      {toolsDrawerOpen && (
        <div className="fixed inset-0 top-[84px] z-50 flex">
          <aside className="w-72 bg-zinc-950/95 backdrop-blur-xl border-r border-red-900/50 p-3 flex flex-col overflow-y-auto space-y-4 shadow-2xl pl-fade-rise">
            <div className="flex items-center justify-between px-1 pb-2 border-b border-zinc-800/80">
              <span className="font-mono text-[11px] uppercase tracking-[0.18em] text-red-400 font-semibold">
                RedLoop Workspaces
              </span>
              <button
                type="button"
                onClick={() => setToolsDrawerOpen(false)}
                className="text-xs font-mono text-zinc-500 hover:text-zinc-200 px-1.5"
              >
                ×
              </button>
            </div>

            {TOOL_GROUPS.map((grp) => (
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
                    className="w-full flex items-center px-2.5 py-2 rounded-lg hover:bg-red-500/10 border border-transparent hover:border-red-500/30 text-left text-xs text-zinc-200 transition-colors"
                  >
                    <span>{item.label}</span>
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
      <main className="flex-1 min-w-0 w-full">
        {tabs.map((tab) => {
          const isVisible = tab.id === activeTab.id;
          return (
            <div
              key={`${tab.id}-${tab.reloadKey}`}
              className={
                isVisible
                  ? tab.view === "home"
                    ? "block h-full w-full px-4 md:px-6 py-2"
                    : tab.view === "web"
                    ? "block h-[calc(100vh-86px)] w-full"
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

              {tab.view === "web" && (
                <div className="py-16 text-center text-xs font-mono text-zinc-500">
                  Rendering {tab.url ?? "website"} inside RedLoop Chromium...
                </div>
              )}

              {tab.view === "search" && tab.query && (
                <SearchResultsView
                  key={`${tab.query}-${tab.reloadKey}`}
                  query={tab.query}
                  onSearch={runSearchQuery}
                  onOpenTool={(view, opts) => openOrSwitchView(view, opts)}
                  onOpenUrl={openExternalUrlInTab}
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

              {tab.view === "inspector" && (
                <WebInspector
                  onLaunchTool={(subMode, seed) => {
                    if (subMode === "shield-url") {
                      openOrSwitchView("shield", { subMode: "url", target: seed });
                    } else if (subMode === "gold-url") {
                      openOrSwitchView("gold", { subMode: "url", target: seed });
                    }
                  }}
                />
              )}

              {tab.view === "gpt" && (
                <SecurityCopilot onNavigate={(v) => openOrSwitchView(v)} />
              )}
            </div>
          );
        })}
      </main>
      {/* ==================== DOWNLOAD SHA-256 TOAST ==================== */}
      {latestDownload && (
        <div className="fixed bottom-4 right-4 z-50 w-80 rounded-xl border border-zinc-800 bg-zinc-950/95 backdrop-blur-xl p-3 shadow-2xl space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-medium text-zinc-100 truncate">
              {latestDownload.state === "completed" ? "Downloaded: " : "Download: "}
              {latestDownload.filename}
            </span>
            <button
              type="button"
              onClick={() => setLatestDownload(null)}
              className="text-zinc-500 hover:text-zinc-200 px-1"
            >
              ×
            </button>
          </div>
          {latestDownload.sha256 && (
            <>
              <div className="text-[10px] font-mono text-zinc-400 truncate">
                SHA-256: {latestDownload.sha256}
              </div>
              <button
                type="button"
                onClick={() => {
                  const hash = latestDownload.sha256!;
                  setLatestDownload(null);
                  runSearchQuery(hash);
                }}
                className="w-full py-1.5 rounded-lg bg-red-600/20 border border-red-500/40 text-red-200 text-[11px] font-mono hover:bg-red-600/30 transition-colors"
              >
                Check Hash in MalwareBazaar →
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}
