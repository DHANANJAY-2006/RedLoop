import { contextBridge, ipcRenderer } from "electron";

export type DesktopTabStateEvent = {
  tabId: string;
  url: string;
  title: string;
  canGoBack: boolean;
  canGoForward: boolean;
  isLoading: boolean;
  isolated: boolean;
};

export type DesktopPageAuditEvent = {
  tabId: string;
  url: string;
  grade: "A" | "B" | "C" | "D" | "F";
  score: number;
  isHttps: boolean;
  missingHeaders: string[];
  presentHeaders: string[];
  issues: string[];
  server?: string;
  checkedAt: number;
};

export type DesktopTrafficEvent = {
  id: string;
  tabId: string;
  ts: string;
  method: string;
  url: string;
  path: string;
  status: number;
  resourceType: string;
  role: string;
  actor: string;
  note: string;
};

export type DesktopNewTabRequest = {
  url: string;
  isolated?: boolean;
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

const api = {
  isDesktop: true,
  navigateTab: (tabId: string, url: string, isolated = false) =>
    ipcRenderer.invoke("browser:navigate", { tabId, url, isolated }),
  setActiveView: (payload: {
    tabId: string;
    isWebTab: boolean;
    overlayOpen: boolean;
    headerHeight?: number;
  }) => ipcRenderer.invoke("browser:set-active-view", payload),
  closeTab: (tabId: string) => ipcRenderer.invoke("browser:close-tab", { tabId }),
  goBack: (tabId: string) => ipcRenderer.invoke("browser:back", { tabId }),
  goForward: (tabId: string) => ipcRenderer.invoke("browser:forward", { tabId }),
  reload: (tabId: string) => ipcRenderer.invoke("browser:reload", { tabId }),
  toggleDevTools: (tabId: string) => ipcRenderer.invoke("browser:devtools", { tabId }),
  setCaptureEnabled: (enabled: boolean) =>
    ipcRenderer.invoke("browser:set-capture", { enabled }),
  setBlockTrackers: (enabled: boolean) =>
    ipcRenderer.invoke("browser:set-block-trackers", { enabled }),
  setShieldSettings: (settings: Partial<DesktopShieldSettings>) =>
    ipcRenderer.invoke("browser:set-shield-settings", settings),
  setProxyMode: (mode: "direct" | "tor" | "custom", customRules?: string) =>
    ipcRenderer.invoke("browser:set-proxy", { mode, customRules }),
  inspectCookies: (tabId: string, url: string): Promise<DesktopCookieSummary> =>
    ipcRenderer.invoke("browser:inspect-cookies", { tabId, url }),
  clearSiteData: (tabId: string, url: string) =>
    ipcRenderer.invoke("browser:clear-site-data", { tabId, url }),
  setIntercept: (args: {
    enabled: boolean;
    allResources?: boolean;
    scopeHosts?: string[];
  }) => ipcRenderer.invoke("browser:set-intercept", args),
  resolveIntercept: (args: {
    requestId: string;
    action: "forward" | "drop";
    headers?: Record<string, string>;
  }) => ipcRenderer.invoke("browser:intercept-resolve", args),
  forwardAllIntercepts: () => ipcRenderer.invoke("browser:intercept-forward-all"),
  setMatchReplaceRules: (rules: DesktopMatchReplaceRule[]) =>
    ipcRenderer.invoke("browser:set-match-replace", { rules }),

  onTabState: (cb: (ev: DesktopTabStateEvent) => void) => {
    const handler = (_: unknown, ev: DesktopTabStateEvent) => cb(ev);
    ipcRenderer.on("redloop:tab-state", handler);
    return () => ipcRenderer.removeListener("redloop:tab-state", handler);
  },
  onPageAudit: (cb: (ev: DesktopPageAuditEvent) => void) => {
    const handler = (_: unknown, ev: DesktopPageAuditEvent) => cb(ev);
    ipcRenderer.on("redloop:page-audit", handler);
    return () => ipcRenderer.removeListener("redloop:page-audit", handler);
  },
  onTrafficEvent: (cb: (ev: DesktopTrafficEvent) => void) => {
    const handler = (_: unknown, ev: DesktopTrafficEvent) => cb(ev);
    ipcRenderer.on("redloop:traffic-event", handler);
    return () => ipcRenderer.removeListener("redloop:traffic-event", handler);
  },
  onOpenNewTab: (cb: (ev: DesktopNewTabRequest) => void) => {
    const handler = (_: unknown, ev: DesktopNewTabRequest) => cb(ev);
    ipcRenderer.on("redloop:open-new-tab", handler);
    return () => ipcRenderer.removeListener("redloop:open-new-tab", handler);
  },
  onTrackerCount: (cb: (count: number) => void) => {
    const handler = (_: unknown, count: number) => cb(count);
    ipcRenderer.on("redloop:tracker-count", handler);
    return () => ipcRenderer.removeListener("redloop:tracker-count", handler);
  },
  onBlockedPermission: (cb: (info: { permission: string; count: number }) => void) => {
    const handler = (_: unknown, info: { permission: string; count: number }) => cb(info);
    ipcRenderer.on("redloop:blocked-permission", handler);
    return () => ipcRenderer.removeListener("redloop:blocked-permission", handler);
  },
  onDownloadEvent: (cb: (ev: DesktopDownloadEvent) => void) => {
    const handler = (_: unknown, ev: DesktopDownloadEvent) => cb(ev);
    ipcRenderer.on("redloop:download-event", handler);
    return () => ipcRenderer.removeListener("redloop:download-event", handler);
  },
  onHttpHistory: (cb: (ev: DesktopHttpHistoryEvent) => void) => {
    const handler = (_: unknown, ev: DesktopHttpHistoryEvent) => cb(ev);
    ipcRenderer.on("redloop:http-history", handler);
    return () => ipcRenderer.removeListener("redloop:http-history", handler);
  },
  onInterceptRequest: (cb: (ev: DesktopInterceptRequest) => void) => {
    const handler = (_: unknown, ev: DesktopInterceptRequest) => cb(ev);
    ipcRenderer.on("redloop:intercept-request", handler);
    return () => ipcRenderer.removeListener("redloop:intercept-request", handler);
  },
  onWebSocketEvent: (cb: (ev: DesktopWebSocketEvent) => void) => {
    const handler = (_: unknown, ev: DesktopWebSocketEvent) => cb(ev);
    ipcRenderer.on("redloop:ws-event", handler);
    return () => ipcRenderer.removeListener("redloop:ws-event", handler);
  },
};

contextBridge.exposeInMainWorld("redloopDesktop", api);
