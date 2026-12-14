"use client";

import { useSyncExternalStore } from "react";
import type {
  DesktopHttpHistoryEvent,
  DesktopInterceptRequest,
  DesktopMatchReplaceRule,
  DesktopWebSocketEvent,
} from "./desktopBridge";

export type InspectorTabId =
  | "dashboard"
  | "target"
  | "proxy"
  | "audit"
  | "repeater"
  | "decoder"
  | "comparer"
  | "sequencer"
  | "logger"
  | "organizer"
  | "rules";

export type ProxySubTabId = "intercept" | "history" | "websockets" | "rules";

export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export type PassiveNote = {
  id?: string;
  severity: string;
  category?: string;
  title: string;
  detail?: string;
  remediation?: string;
  evidence?: string;
};

export type PassiveIssue = {
  id: string;
  ruleId: string;
  severity: SeverityLevel;
  category: string;
  title: string;
  detail: string;
  remediation: string;
  evidence: string;
  url: string;
  host: string;
  method: string;
  source: "browser" | "repeater";
  ts: string;
};

export type RepeaterResponseData = {
  status: number;
  reason: string;
  finalUrl: string;
  elapsedMs: number;
  bytes: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  notes: PassiveNote[];
};

export type RepeaterSnapshot = {
  ts: string;
  method: string;
  url: string;
  headersText: string;
  bodyText: string;
  response: RepeaterResponseData | null;
};

export type RepeaterTabState = {
  id: string;
  name: string;
  method: string;
  url: string;
  headersText: string;
  bodyText: string;
  followRedirects: boolean;
  loading: boolean;
  error: string | null;
  response: RepeaterResponseData | null;
  history: RepeaterSnapshot[];
  historyIndex: number;
};

export type OrganizerItem = {
  id: string;
  ts: string;
  label: string;
  method: string;
  url: string;
  status: number;
  severity: SeverityLevel;
  tags: string[];
  notes: string;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
  requestBody?: string;
  responseBody?: string;
};

export type CustomPassiveRule = {
  id: string;
  enabled: boolean;
  name: string;
  severity: SeverityLevel;
  target: "headers" | "body" | "both";
  pattern: string;
};

export type InspectorEventLog = {
  id: string;
  ts: string;
  module: string;
  level: "info" | "warn" | "alert";
  message: string;
};

export type InspectorStoreState = {
  activeTab: InspectorTabId;
  proxySubTab: ProxySubTabId;
  scopeHosts: string[];
  excludeOutOfScope: boolean;
  interceptEnabled: boolean;
  interceptAllResources: boolean;
  interceptQueue: DesktopInterceptRequest[];
  wsHistory: DesktopWebSocketEvent[];
  matchReplaceRules: DesktopMatchReplaceRule[];
  passiveIssues: PassiveIssue[];
  repeaterTabs: RepeaterTabState[];
  activeRepeaterId: string;
  decoderInput: string;
  comparerA: string;
  comparerB: string;
  sequencerInput: string;
  organizerItems: OrganizerItem[];
  customRules: CustomPassiveRule[];
  eventLogs: InspectorEventLog[];
};

const listeners = new Set<() => void>();

function createDefaultRepeaterTab(index = 1): RepeaterTabState {
  return {
    id: `rep-${Date.now()}-${index}`,
    name: `${index}`,
    method: "GET",
    url: "https://example.com/",
    headersText: "Accept: text/html,application/json\nUser-Agent: RedLoop-Repeater/1.0",
    bodyText: "",
    followRedirects: false,
    loading: false,
    error: null,
    response: null,
    history: [],
    historyIndex: -1,
  };
}

let state: InspectorStoreState = {
  activeTab: "dashboard",
  proxySubTab: "history",
  scopeHosts: [],
  excludeOutOfScope: false,
  interceptEnabled: false,
  interceptAllResources: false,
  interceptQueue: [],
  wsHistory: [],
  matchReplaceRules: [
    {
      id: "mr-default-1",
      enabled: false,
      phase: "request-header",
      headerName: "X-RedLoop-Audit",
      match: "",
      replace: "authorized-qa",
      isRegex: false,
    },
  ],
  passiveIssues: [],
  repeaterTabs: [createDefaultRepeaterTab(1)],
  activeRepeaterId: "",
  decoderInput: "",
  comparerA: "",
  comparerB: "",
  sequencerInput: "",
  organizerItems: [],
  customRules: [
    {
      id: "cr-default-debug",
      enabled: true,
      name: "Debug Mode / Environment Marker",
      severity: "info",
      target: "both",
      pattern: "x-debug-token|debug\\s*=\\s*true|NODE_ENV=development",
    },
  ],
  eventLogs: [
    {
      id: "log-init",
      ts: new Date().toISOString(),
      module: "Engine",
      level: "info",
      message: "RedLoop Web Proxy & Inspector initialized.",
    },
  ],
};

state = {
  ...state,
  activeRepeaterId: state.repeaterTabs[0].id,
};

function emit() {
  listeners.forEach((fn) => fn());
}

function updateState(updater: (prev: InspectorStoreState) => InspectorStoreState) {
  state = updater(state);
  emit();
}

export function subscribeInspector(fn: () => void) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function getInspectorSnapshot(): InspectorStoreState {
  return state;
}

export function useInspectorStore(): InspectorStoreState {
  return useSyncExternalStore(
    subscribeInspector,
    getInspectorSnapshot,
    getInspectorSnapshot,
  );
}

export function isHostInScope(host: string, scopeHosts: string[]): boolean {
  if (scopeHosts.length === 0) return true;
  const cleanHost = host.split(":")[0].toLowerCase();
  return scopeHosts.some((raw) => {
    const rule = raw.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    if (!rule) return false;
    return cleanHost === rule || cleanHost.endsWith(`.${rule}`);
  });
}

export function setInspectorNavigation(tab: InspectorTabId, proxySubTab?: ProxySubTabId) {
  updateState((prev) => ({
    ...prev,
    activeTab: tab,
    proxySubTab: proxySubTab ?? prev.proxySubTab,
  }));
}

export function pushEventLog(
  moduleName: string,
  level: "info" | "warn" | "alert",
  message: string,
) {
  updateState((prev) => ({
    ...prev,
    eventLogs: [
      {
        id: `ev-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        ts: new Date().toISOString(),
        module: moduleName,
        level,
        message,
      },
      ...prev.eventLogs,
    ].slice(0, 300),
  }));
}

export function clearEventLogs() {
  updateState((prev) => ({ ...prev, eventLogs: [] }));
}

export function addScopeHost(rawHost: string) {
  const clean = rawHost
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0];
  if (!clean) return;
  updateState((prev) => {
    if (prev.scopeHosts.includes(clean)) return prev;
    return {
      ...prev,
      scopeHosts: [...prev.scopeHosts, clean],
      eventLogs: [
        {
          id: `scope-${Date.now()}`,
          ts: new Date().toISOString(),
          module: "Target",
          level: "info" as const,
          message: `Added '${clean}' to Target Scope.`,
        },
        ...prev.eventLogs,
      ].slice(0, 300),
    };
  });
}

export function removeScopeHost(host: string) {
  updateState((prev) => ({
    ...prev,
    scopeHosts: prev.scopeHosts.filter((h) => h !== host),
  }));
}

export function setExcludeOutOfScope(enabled: boolean) {
  updateState((prev) => ({ ...prev, excludeOutOfScope: enabled }));
}

export function setInterceptState(enabled: boolean, allResources?: boolean) {
  updateState((prev) => ({
    ...prev,
    interceptEnabled: enabled,
    interceptAllResources: allResources ?? prev.interceptAllResources,
    interceptQueue: enabled ? prev.interceptQueue : [],
    eventLogs: [
      {
        id: `int-tog-${Date.now()}`,
        ts: new Date().toISOString(),
        module: "Proxy",
        level: (enabled ? "warn" : "info") as "warn" | "info",
        message: enabled ? "Proxy Intercept enabled." : "Proxy Intercept disabled (queue flushed).",
      },
      ...prev.eventLogs,
    ].slice(0, 300),
  }));
}

export function pushInterceptRequest(req: DesktopInterceptRequest) {
  updateState((prev) => ({
    ...prev,
    interceptQueue: [...prev.interceptQueue, req].slice(0, 100),
  }));
}

export function removeInterceptRequest(requestId: string) {
  updateState((prev) => ({
    ...prev,
    interceptQueue: prev.interceptQueue.filter((r) => r.requestId !== requestId),
  }));
}

export function clearInterceptQueue() {
  updateState((prev) => ({ ...prev, interceptQueue: [] }));
}

export function pushWsEvent(ev: DesktopWebSocketEvent) {
  updateState((prev) => ({
    ...prev,
    wsHistory: [ev, ...prev.wsHistory].slice(0, 250),
  }));
}

export function clearWsHistory() {
  updateState((prev) => ({ ...prev, wsHistory: [] }));
}

export function setMatchReplaceRules(rules: DesktopMatchReplaceRule[]) {
  updateState((prev) => ({ ...prev, matchReplaceRules: rules }));
}

function normalizeSeverity(raw: string): SeverityLevel {
  const s = (raw || "").toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") {
    return s;
  }
  return "info";
}

export function addPassiveNotes(
  url: string,
  method: string,
  notes: PassiveNote[],
  source: "browser" | "repeater",
) {
  if (!notes.length) return;
  let host = "";
  try {
    host = new URL(url).host;
  } catch {
    host = url;
  }
  updateState((prev) => {
    const existingKeys = new Set(prev.passiveIssues.map((i) => `${i.ruleId}::${i.host}::${i.title}`));
    const additions: PassiveIssue[] = [];
    for (const n of notes) {
      const ruleId = n.id || n.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 32);
      const key = `${ruleId}::${host}::${n.title}`;
      if (existingKeys.has(key)) continue;
      existingKeys.add(key);
      additions.push({
        id: `pi-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        ruleId,
        severity: normalizeSeverity(n.severity),
        category: n.category || "Passive Audit",
        title: n.title,
        detail: n.detail || n.title,
        remediation: n.remediation || "Review response headers and server configuration.",
        evidence: n.evidence || "",
        url,
        host,
        method,
        source,
        ts: new Date().toISOString(),
      });
    }
    if (additions.length === 0) return prev;
    return {
      ...prev,
      passiveIssues: [...additions, ...prev.passiveIssues].slice(0, 400),
    };
  });
}

export function ingestHttpEventForPassiveAudit(ev: DesktopHttpHistoryEvent) {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(ev.responseHeaders || {})) {
    lower[k.toLowerCase()] = v;
  }

  const notes: PassiveNote[] = [];
  if (ev.resourceType === "mainFrame" || ev.resourceType === "xhr") {
    if (ev.url.startsWith("https://") && !lower["strict-transport-security"]) {
      notes.push({
        id: "hdr-missing-hsts",
        severity: "medium",
        category: "Transport Security",
        title: "Missing HSTS header",
        detail: "HTTPS response lacks Strict-Transport-Security.",
        remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
      });
    }
    if (!lower["content-security-policy"]) {
      notes.push({
        id: "hdr-missing-csp",
        severity: "medium",
        category: "Browser Hardening",
        title: "Missing Content-Security-Policy header",
        detail: "No CSP limits script or frame sources.",
        remediation: "Deploy a restrictive Content-Security-Policy.",
      });
    }
    const csp = (lower["content-security-policy"] || "").toLowerCase();
    if (!lower["x-frame-options"] && !csp.includes("frame-ancestors")) {
      notes.push({
        id: "hdr-missing-xfo",
        severity: "low",
        category: "Clickjacking",
        title: "Missing clickjacking protection",
        detail: "Neither X-Frame-Options nor CSP frame-ancestors is present.",
        remediation: "Set X-Frame-Options: DENY or CSP frame-ancestors.",
      });
    }
    if ((lower["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
      notes.push({
        id: "hdr-missing-nosniff",
        severity: "low",
        category: "MIME Sniffing",
        title: "Missing X-Content-Type-Options: nosniff",
        detail: "Response lacks nosniff protection.",
        remediation: "Add X-Content-Type-Options: nosniff.",
      });
    }
    if (lower["access-control-allow-origin"] === "*") {
      notes.push({
        id: "hdr-wildcard-cors",
        severity: "medium",
        category: "CORS Policy",
        title: "Wildcard CORS (Access-Control-Allow-Origin: *)",
        detail: "Origin allows wildcard cross-origin reads.",
        remediation: "Allowlist trusted origins for sensitive endpoints.",
        evidence: "Access-Control-Allow-Origin: *",
      });
    }
    for (const hdr of ["server", "x-powered-by"]) {
      if (lower[hdr]) {
        notes.push({
          id: `hdr-banner-${hdr}`,
          severity: "info",
          category: "Fingerprinting",
          title: `Technology banner exposed: ${hdr}=${lower[hdr]}`,
          detail: "Response discloses server/runtime metadata.",
          remediation: `Minimize or remove ${hdr} header.`,
          evidence: `${hdr}: ${lower[hdr]}`,
        });
      }
    }
  }

  // Evaluate enabled custom passive header rules against live browser headers
  for (const rule of state.customRules) {
    if (!rule.enabled || rule.target === "body" || !rule.pattern.trim()) continue;
    try {
      const rx = new RegExp(rule.pattern, "i");
      const hdrText = Object.entries(ev.responseHeaders || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n");
      const m = rx.exec(hdrText);
      if (m) {
        notes.push({
          id: `custom-${rule.id}`,
          severity: rule.severity,
          category: "Custom Passive Rule",
          title: rule.name,
          detail: `Matched custom header rule '${rule.pattern}'.`,
          evidence: m[0],
        });
      }
    } catch {
      // Ignore invalid regex in user rule
    }
  }

  if (notes.length > 0) {
    addPassiveNotes(ev.url, ev.method, notes, "browser");
  }
}

export function clearPassiveIssues() {
  updateState((prev) => ({ ...prev, passiveIssues: [] }));
}

export function addRepeaterTab(seed?: {
  method?: string;
  url?: string;
  headersText?: string;
  bodyText?: string;
  name?: string;
}) {
  updateState((prev) => {
    const nextNum = prev.repeaterTabs.length + 1;
    const base = createDefaultRepeaterTab(nextNum);
    const created: RepeaterTabState = {
      ...base,
      name: seed?.name || `${nextNum}`,
      method: seed?.method || base.method,
      url: seed?.url || base.url,
      headersText: seed?.headersText ?? base.headersText,
      bodyText: seed?.bodyText ?? base.bodyText,
    };
    return {
      ...prev,
      repeaterTabs: [...prev.repeaterTabs, created],
      activeRepeaterId: created.id,
      activeTab: "repeater",
    };
  });
}

export function selectRepeaterTab(id: string) {
  updateState((prev) => ({ ...prev, activeRepeaterId: id }));
}

export function closeRepeaterTab(id: string) {
  updateState((prev) => {
    if (prev.repeaterTabs.length <= 1) return prev;
    const remaining = prev.repeaterTabs.filter((t) => t.id !== id);
    const nextActive =
      prev.activeRepeaterId === id ? remaining[remaining.length - 1].id : prev.activeRepeaterId;
    return {
      ...prev,
      repeaterTabs: remaining,
      activeRepeaterId: nextActive,
    };
  });
}

export function updateRepeaterTab(
  id: string,
  patch: Partial<RepeaterTabState>,
) {
  updateState((prev) => ({
    ...prev,
    repeaterTabs: prev.repeaterTabs.map((t) => (t.id === id ? { ...t, ...patch } : t)),
  }));
}

export function stepRepeaterHistory(id: string, delta: -1 | 1) {
  updateState((prev) => ({
    ...prev,
    repeaterTabs: prev.repeaterTabs.map((t) => {
      if (t.id !== id || t.history.length === 0) return t;
      const nextIdx = Math.max(0, Math.min(t.history.length - 1, t.historyIndex + delta));
      const snap = t.history[nextIdx];
      return {
        ...t,
        historyIndex: nextIdx,
        method: snap.method,
        url: snap.url,
        headersText: snap.headersText,
        bodyText: snap.bodyText,
        response: snap.response,
      };
    }),
  }));
}

export function sendItemToRepeater(item: {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  label?: string;
}) {
  const hdrLines = Object.entries(item.headers || {})
    .filter(([k]) => !k.startsWith(":"))
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  updateState((prev) => {
    const active = prev.repeaterTabs.find((t) => t.id === prev.activeRepeaterId);
    // If active repeater tab is untouched default example.com with no response, populate it; otherwise create new tab
    if (active && !active.response && active.url === "https://example.com/") {
      return {
        ...prev,
        activeTab: "repeater",
        repeaterTabs: prev.repeaterTabs.map((t) =>
          t.id === active.id
            ? {
                ...t,
                method: item.method || "GET",
                url: item.url,
                headersText: hdrLines || "Accept: */*",
                bodyText: item.body || "",
                error: null,
              }
            : t,
        ),
      };
    }
    const num = prev.repeaterTabs.length + 1;
    const created: RepeaterTabState = {
      ...createDefaultRepeaterTab(num),
      name: item.label || `${num}`,
      method: item.method || "GET",
      url: item.url,
      headersText: hdrLines || "Accept: */*",
      bodyText: item.body || "",
    };
    return {
      ...prev,
      activeTab: "repeater",
      repeaterTabs: [...prev.repeaterTabs, created],
      activeRepeaterId: created.id,
    };
  });
}

export function sendToDecoder(text: string) {
  updateState((prev) => ({ ...prev, decoderInput: text, activeTab: "decoder" }));
}

export function setDecoderInput(text: string) {
  updateState((prev) => ({ ...prev, decoderInput: text }));
}

export function sendToComparer(slot: "A" | "B", text: string) {
  updateState((prev) => ({
    ...prev,
    comparerA: slot === "A" ? text : prev.comparerA,
    comparerB: slot === "B" ? text : prev.comparerB,
    activeTab: "comparer",
  }));
}

export function setComparerText(slot: "A" | "B", text: string) {
  updateState((prev) => ({
    ...prev,
    comparerA: slot === "A" ? text : prev.comparerA,
    comparerB: slot === "B" ? text : prev.comparerB,
  }));
}

export function setSequencerInput(text: string) {
  updateState((prev) => ({ ...prev, sequencerInput: text }));
}

export function addOrganizerItem(item: Omit<OrganizerItem, "id" | "ts">) {
  updateState((prev) => ({
    ...prev,
    organizerItems: [
      {
        ...item,
        id: `org-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        ts: new Date().toISOString(),
      },
      ...prev.organizerItems,
    ].slice(0, 250),
    eventLogs: [
      {
        id: `org-ev-${Date.now()}`,
        ts: new Date().toISOString(),
        module: "Organizer",
        level: "info" as const,
        message: `Saved ${item.method} ${item.url} to Organizer.`,
      },
      ...prev.eventLogs,
    ].slice(0, 300),
  }));
}

export function updateOrganizerItem(id: string, patch: Partial<OrganizerItem>) {
  updateState((prev) => ({
    ...prev,
    organizerItems: prev.organizerItems.map((it) => (it.id === id ? { ...it, ...patch } : it)),
  }));
}

export function deleteOrganizerItem(id: string) {
  updateState((prev) => ({
    ...prev,
    organizerItems: prev.organizerItems.filter((it) => it.id !== id),
  }));
}

export function setCustomRules(rules: CustomPassiveRule[]) {
  updateState((prev) => ({ ...prev, customRules: rules }));
}
