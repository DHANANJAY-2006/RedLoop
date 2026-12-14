"use client";

import type { ActivePageAudit, CapturedTrafficEvent } from "./findingsStore";

export type DesktopTabStateEvent = {
  tabId: string;
  url: string;
  title: string;
  canGoBack: boolean;
  canGoForward: boolean;
  isLoading: boolean;
  isolated: boolean;
};

export type DesktopPageAuditEvent = ActivePageAudit & {
  tabId: string;
};

export type DesktopTrafficEvent = CapturedTrafficEvent & {
  tabId: string;
};

export type DesktopCookieSummary = {
  total: number;
  noHttpOnly: number;
  noSecure: number;
  noSameSite: number;
  cookies: { name: string; httpOnly: boolean; secure: boolean; sameSite: string }[];
};

export type DesktopHttpHistoryEvent = {
  id: string;
  tabId: string;
  ts: string;
  method: string;
  url: string;
  host: string;
  path: string;
  status: number;
  resourceType: string;
  mimeType: string;
  durationMs: number;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
};

export type DesktopDownloadEvent = {
  filename: string;
  state: "completed" | "cancelled" | "interrupted";
  bytes: number;
  sha256?: string;
  savePath?: string;
};

export type DesktopShieldSettings = {
  blockTrackers: boolean;
  httpsOnly: boolean;
  stripReferer: boolean;
  uaProfile: "default" | "hardened" | "mobile";
};

export type DesktopMatchReplaceRule = {
  id: string;
  enabled: boolean;
  phase: "request-header" | "response-header" | "url";
  headerName?: string;
  match: string;
  replace: string;
  isRegex?: boolean;
};

export type DesktopInterceptRequest = {
  requestId: string;
  tabId: string;
  ts: string;
  method: string;
  url: string;
  resourceType: string;
  headers: Record<string, string>;
};

export type DesktopWebSocketEvent = {
  id: string;
  tabId: string;
  ts: string;
  url: string;
  host: string;
  phase: "handshake" | "connected" | "error";
  status: number;
  headers: Record<string, string>;
};

export type DesktopBridge = {
  isDesktop: boolean;
  navigateTab: (tabId: string, url: string, isolated?: boolean) => Promise<{ ok: boolean; error?: string }>;
  setActiveView: (payload: {
    tabId: string;
    isWebTab: boolean;
    overlayOpen: boolean;
    headerHeight?: number;
  }) => Promise<{ ok: boolean }>;
  closeTab: (tabId: string) => Promise<{ ok: boolean }>;
  goBack: (tabId: string) => Promise<{ ok: boolean }>;
  goForward: (tabId: string) => Promise<{ ok: boolean }>;
  reload: (tabId: string) => Promise<{ ok: boolean }>;
  toggleDevTools: (tabId: string) => Promise<{ ok: boolean }>;
  setCaptureEnabled: (enabled: boolean) => Promise<{ ok: boolean; captureEnabled: boolean }>;
  setBlockTrackers: (enabled: boolean) => Promise<{ ok: boolean; blockTrackers: boolean }>;
  setShieldSettings: (
    settings: Partial<DesktopShieldSettings>,
  ) => Promise<{ ok: boolean } & DesktopShieldSettings>;
  setProxyMode: (
    mode: "direct" | "tor" | "custom",
    customRules?: string,
  ) => Promise<{ ok: boolean; mode: string }>;
  inspectCookies: (tabId: string, url: string) => Promise<DesktopCookieSummary>;
  clearSiteData: (tabId: string, url: string) => Promise<{ ok: boolean }>;
  setIntercept: (args: {
    enabled: boolean;
    allResources?: boolean;
    scopeHosts?: string[];
  }) => Promise<{ ok: boolean; interceptEnabled: boolean; interceptAllResources: boolean; pending: number }>;
  resolveIntercept: (args: {
    requestId: string;
    action: "forward" | "drop";
    headers?: Record<string, string>;
  }) => Promise<{ ok: boolean; pending?: number; reason?: string }>;
  forwardAllIntercepts: () => Promise<{ ok: boolean; pending: number }>;
  setMatchReplaceRules: (rules: DesktopMatchReplaceRule[]) => Promise<{ ok: boolean; count: number }>;
  onTabState: (cb: (ev: DesktopTabStateEvent) => void) => () => void;
  onPageAudit: (cb: (ev: DesktopPageAuditEvent) => void) => () => void;
  onTrafficEvent: (cb: (ev: DesktopTrafficEvent) => void) => () => void;
  onOpenNewTab: (cb: (ev: { url: string; isolated?: boolean }) => void) => () => void;
  onTrackerCount: (cb: (count: number) => void) => () => void;
  onBlockedPermission: (cb: (info: { permission: string; count: number }) => void) => () => void;
  onDownloadEvent: (cb: (ev: DesktopDownloadEvent) => void) => () => void;
  onHttpHistory: (cb: (ev: DesktopHttpHistoryEvent) => void) => () => void;
  onInterceptRequest: (cb: (ev: DesktopInterceptRequest) => void) => () => void;
  onWebSocketEvent: (cb: (ev: DesktopWebSocketEvent) => void) => () => void;
};

export function getDesktopBridge(): DesktopBridge | null {
  if (typeof window === "undefined") return null;
  const w = window as unknown as { redloopDesktop?: DesktopBridge };
  return w.redloopDesktop?.isDesktop ? w.redloopDesktop : null;
}
