import {
  app,
  BaseWindow,
  ipcMain,
  protocol,
  session,
  WebContentsView,
} from "electron";
import { ChildProcess, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

// Harden Chromium against WebRTC local/public IP leaks
app.commandLine.appendSwitch(
  "force-webrtc-ip-handling-policy",
  "disable_non_proxied_udp",
);

protocol.registerSchemesAsPrivileged([
  {
    scheme: "app",
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      corsEnabled: true,
    },
  },
]);

type PageAudit = {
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

type SiteTabRecord = {
  tabId: string;
  view: WebContentsView;
  partition: string;
  isolated: boolean;
  url: string;
  title: string;
  isLoading: boolean;
};

const DEFAULT_HEADER_HEIGHT = 86;
const REPO_ROOT = path.resolve(__dirname, "../..");
const PACKAGED_UI_DIR = path.join(process.resourcesPath, "ui");
const STATIC_UI_DIR =
  app.isPackaged && fs.existsSync(PACKAGED_UI_DIR)
    ? PACKAGED_UI_DIR
    : path.join(REPO_ROOT, "frontend", "out");
const BACKEND_DIR = path.join(REPO_ROOT, "backend");
const DEV_UI_URL = (process.env.REDLOOP_UI_URL || "").trim();

const TRACKER_DOMAINS = [
  "doubleclick.net",
  "googlesyndication.com",
  "google-analytics.com",
  "googletagmanager.com",
  "googleadservices.com",
  "connect.facebook.net",
  "ads-twitter.com",
  "analytics.twitter.com",
  "scorecardresearch.com",
  "hotjar.com",
  "mixpanel.com",
  "segment.io",
  "segment.com",
  "amplitude.com",
  "criteo.com",
  "taboola.com",
  "outbrain.com",
  "quantserve.com",
  "clarity.ms",
  "bing.com/action",
  "coinhive.com",
  "coin-hive.com",
  "jsecoin.com",
  "minero.cc",
  "fullstory.com",
  "mouseflow.com",
  "newrelic.com",
  "nr-data.net",
  "sentry.io",
  "bugsnag.com",
  "demdex.net",
  "omtrdc.net",
];

const UA_PROFILES: Record<"default" | "hardened" | "mobile", string | null> = {
  default: null,
  hardened:
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
  mobile:
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
};

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".ttf": "font/ttf",
  ".txt": "text/plain; charset=utf-8",
};

let mainWindow: BaseWindow | null = null;
let shellView: WebContentsView | null = null;
let activeTabId: string | null = null;
let activeIsWebTab = false;
let overlayOpen = false;
let headerHeight = DEFAULT_HEADER_HEIGHT;

let captureEnabled = false;
let blockTrackers = true;
let httpsOnly = true;
let stripReferer = true;
let uaProfile: "default" | "hardened" | "mobile" = "default";
let activeProxyConfig: Electron.ProxyConfig = { mode: "direct" };

type MatchReplaceRule = {
  id: string;
  enabled: boolean;
  phase: "request-header" | "response-header" | "url";
  headerName?: string;
  match: string;
  replace: string;
  isRegex?: boolean;
};

type InterceptHolder = {
  requestId: string;
  url: string;
  reqHeaders: Record<string, string | string[]>;
  callback: (resp: { cancel?: boolean; requestHeaders?: Record<string, string | string[]> }) => void;
  timer: ReturnType<typeof setTimeout>;
};

let interceptEnabled = false;
let interceptAllResources = false;
let interceptScopeHosts: string[] = [];
let matchReplaceRules: MatchReplaceRule[] = [];
const interceptHolders = new Map<string, InterceptHolder>();
const interceptedSeenIds = new Set<number>();

let blockedTrackerCount = 0;
let blockedPermissionCount = 0;
let trafficSeq = 1;
let wsSeq = 1;
let embeddedBackendProc: ChildProcess | null = null;

function isInternalAppOrBackendUrl(rawUrl: string): boolean {
  return (
    rawUrl.startsWith("app://") ||
    rawUrl.startsWith("devtools://") ||
    rawUrl.startsWith("http://127.0.0.1:8080") ||
    rawUrl.startsWith("http://localhost:8080")
  );
}

function matchesInterceptScope(rawUrl: string): boolean {
  if (interceptScopeHosts.length === 0) return true;
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return interceptScopeHosts.some((s) => {
      const clean = s.trim().toLowerCase();
      return clean ? host === clean || host.endsWith(`.${clean}`) : false;
    });
  } catch {
    return false;
  }
}

function applyMatchReplaceText(input: string, rule: MatchReplaceRule): string {
  if (!rule.match) return input;
  if (rule.isRegex) {
    try {
      const rx = new RegExp(rule.match, "gi");
      return input.replace(rx, rule.replace);
    } catch {
      return input;
    }
  }
  return input.split(rule.match).join(rule.replace);
}

function applyHeaderRules(
  headers: Record<string, string | string[]>,
  phase: "request-header" | "response-header",
): Record<string, string | string[]> {
  const active = matchReplaceRules.filter((r) => r.enabled && r.phase === phase);
  if (active.length === 0) return headers;
  const next: Record<string, string | string[]> = { ...headers };
  for (const rule of active) {
    const hName = (rule.headerName || "").trim();
    if (hName) {
      const existingKey = Object.keys(next).find((k) => k.toLowerCase() === hName.toLowerCase());
      if (!rule.match) {
        if (rule.replace === "") {
          if (existingKey) delete next[existingKey];
        } else {
          next[existingKey || hName] = rule.replace;
        }
      } else if (existingKey) {
        const currentVal = Array.isArray(next[existingKey])
          ? (next[existingKey] as string[]).join(", ")
          : String(next[existingKey]);
        next[existingKey] = applyMatchReplaceText(currentVal, rule);
      }
    } else if (rule.match) {
      for (const k of Object.keys(next)) {
        const val = Array.isArray(next[k]) ? (next[k] as string[]).join(", ") : String(next[k]);
        next[k] = applyMatchReplaceText(val, rule);
      }
    }
  }
  return next;
}

function flushAllIntercepts() {
  for (const [id, holder] of interceptHolders.entries()) {
    clearTimeout(holder.timer);
    interceptHolders.delete(id);
    try {
      holder.callback({ cancel: false, requestHeaders: holder.reqHeaders });
    } catch {
      // Ignore already resolved
    }
  }
}

const siteTabs = new Map<string, SiteTabRecord>();
const hookedPartitions = new Set<string>();
const pendingReqMeta = new Map<
  number,
  { startMs: number; requestHeaders: Record<string, string> }
>();

function sanitizeHeaderMap(
  headers: Record<string, string | string[]> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  for (const [k, v] of Object.entries(headers)) {
    const kl = k.toLowerCase();
    if (kl === "cookie" || kl === "set-cookie" || kl === "authorization" || kl === "x-api-key") {
      out[k] = "[REDACTED]";
    } else {
      const val = Array.isArray(v) ? v.join(", ") : String(v);
      out[k] = val.slice(0, 500);
    }
  }
  return out;
}

function checkBackendAlive(): Promise<boolean> {
  return new Promise((resolve) => {
    const req = http.get("http://127.0.0.1:8080/api/health", (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.setTimeout(750, () => {
      req.destroy();
      resolve(false);
    });
    req.on("error", () => resolve(false));
  });
}

async function ensureBackendRunning() {
  if (await checkBackendAlive()) {
    return;
  }

  const binName = process.platform === "win32" ? "redloop-engine.exe" : "redloop-engine";
  const packagedBin = path.join(process.resourcesPath, "engine", "redloop-engine", binName);

  if (app.isPackaged && fs.existsSync(packagedBin)) {
    try {
      embeddedBackendProc = spawn(packagedBin, [], {
        cwd: path.dirname(packagedBin),
        env: { ...process.env },
        stdio: "ignore",
        windowsHide: true,
      });
      embeddedBackendProc.on("exit", () => {
        embeddedBackendProc = null;
      });
    } catch {
      embeddedBackendProc = null;
    }
    return;
  }

  const venvUvicorn =
    process.platform === "win32"
      ? path.join(REPO_ROOT, ".venv", "Scripts", "uvicorn.exe")
      : path.join(REPO_ROOT, ".venv", "bin", "uvicorn");
  const hasVenvUvicorn = fs.existsSync(venvUvicorn);
  const cmd = hasVenvUvicorn
    ? venvUvicorn
    : process.platform === "win32"
    ? "python"
    : "python3";
  const args = hasVenvUvicorn
    ? ["main:app", "--host", "127.0.0.1", "--port", "8080"]
    : ["-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8080"];

  try {
    embeddedBackendProc = spawn(cmd, args, {
      cwd: BACKEND_DIR,
      env: {
        ...process.env,
        PYTHONPATH: BACKEND_DIR,
      },
      stdio: "ignore",
      windowsHide: true,
    });
    embeddedBackendProc.on("exit", () => {
      embeddedBackendProc = null;
    });
  } catch {
    embeddedBackendProc = null;
  }
}

function registerAppProtocol() {
  protocol.handle("app", async (request) => {
    const u = new URL(request.url);
    let relPath = decodeURIComponent(u.pathname || "/");
    if (relPath === "/" || relPath === "") {
      relPath = "/index.html";
    }
    const safeRel = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, "");
    let targetFile = path.join(STATIC_UI_DIR, safeRel);

    if (!targetFile.startsWith(STATIC_UI_DIR)) {
      return new Response("Forbidden", { status: 403 });
    }
    if (!fs.existsSync(targetFile) || fs.statSync(targetFile).isDirectory()) {
      const htmlAlt = `${targetFile}.html`;
      if (fs.existsSync(htmlAlt)) {
        targetFile = htmlAlt;
      } else {
        targetFile = path.join(STATIC_UI_DIR, "index.html");
      }
    }

    const ext = path.extname(targetFile).toLowerCase();
    const mime = MIME_TYPES[ext] || "application/octet-stream";
    const bytes = await fs.promises.readFile(targetFile);
    return new Response(bytes, {
      status: 200,
      headers: { "Content-Type": mime },
    });
  });
}

function isTrackerUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase();
    const combined = `${host}${u.pathname.toLowerCase()}`;
    return TRACKER_DOMAINS.some(
      (d) => host === d || host.endsWith(`.${d}`) || combined.includes(d),
    );
  } catch {
    return false;
  }
}

function isLocalHostUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1";
  } catch {
    return false;
  }
}

function sanitizeHeadersForCapture(headers: Record<string, string | string[]>): string {
  const safeKeys = [
    "content-type",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "access-control-allow-origin",
    "server",
  ];
  const notes: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    const kl = k.toLowerCase();
    if (kl === "set-cookie" || kl === "cookie" || kl === "authorization") {
      notes.push("auth-hdr-stripped");
    } else if (safeKeys.includes(kl)) {
      const val = Array.isArray(v) ? v[0] : v;
      notes.push(`${k}=${String(val).slice(0, 80)}`);
    }
  }
  return notes.join("; ");
}

function auditMainFrameHeaders(
  tabId: string,
  pageUrl: string,
  headers: Record<string, string[]>,
): PageAudit {
  const lower: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    lower[k.toLowerCase()] = v;
  }

  const isHttps = pageUrl.startsWith("https://");
  const expected: [string, string, number][] = [
    ["strict-transport-security", "HSTS", 20],
    ["content-security-policy", "CSP", 25],
    ["x-frame-options", "X-Frame-Options", 15],
    ["x-content-type-options", "X-Content-Type-Options", 10],
    ["referrer-policy", "Referrer-Policy", 10],
  ];

  let score = isHttps ? 20 : 0;
  const missingHeaders: string[] = [];
  const presentHeaders: string[] = [];
  const issues: string[] = [];

  if (!isHttps) {
    issues.push("Connection is unencrypted HTTP (no TLS).");
  }

  for (const [hdr, label, pts] of expected) {
    if (lower[hdr] && lower[hdr].length > 0) {
      score += pts;
      presentHeaders.push(label);
    } else {
      missingHeaders.push(label);
    }
  }

  const acao = (lower["access-control-allow-origin"] || [])[0];
  if (acao === "*") {
    issues.push("Wildcard CORS header (Access-Control-Allow-Origin: *).");
  }

  const setCookies = lower["set-cookie"] || [];
  for (const rawCookie of setCookies) {
    const cl = rawCookie.toLowerCase();
    if (!cl.includes("httponly") || (isHttps && !cl.includes("secure"))) {
      issues.push("Session cookie set without both HttpOnly and Secure flags.");
      score = Math.max(0, score - 10);
      break;
    }
  }

  const server = (lower["server"] || lower["x-powered-by"] || [])[0];
  if (server) {
    issues.push(`Server version header exposed (${server}).`);
  }

  const grade: PageAudit["grade"] =
    score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : score >= 30 ? "D" : "F";

  return {
    tabId,
    url: pageUrl,
    grade,
    score,
    isHttps,
    missingHeaders,
    presentHeaders,
    issues,
    server,
    checkedAt: Date.now(),
  };
}

function attachSessionHooks(partition: string, tabIdForPartition?: string) {
  if (hookedPartitions.has(partition)) return;
  hookedPartitions.add(partition);

  const ses = session.fromPartition(partition);

  // 1. Deny-by-default permissions (blocks silent camera/mic/location/notifications/MIDI)
  ses.setPermissionRequestHandler((_wc, permission, callback) => {
    const allowed = permission === "fullscreen" || permission === "clipboard-sanitized-write";
    if (!allowed) {
      blockedPermissionCount += 1;
      if (shellView && !shellView.webContents.isDestroyed()) {
        shellView.webContents.send("redloop:blocked-permission", {
          permission,
          count: blockedPermissionCount,
        });
      }
    }
    callback(allowed);
  });

  // 2. Tracker blocking + Match&Replace URL rewrite + HTTPS-Only upgrade on outbound web requests
  ses.webRequest.onBeforeRequest((details, callback) => {
    if (
      blockTrackers &&
      details.resourceType !== "mainFrame" &&
      (details.url.startsWith("http://") || details.url.startsWith("https://")) &&
      isTrackerUrl(details.url)
    ) {
      blockedTrackerCount += 1;
      if (shellView && !shellView.webContents.isDestroyed()) {
        shellView.webContents.send("redloop:tracker-count", blockedTrackerCount);
      }
      callback({ cancel: true });
      return;
    }

    if (!isInternalAppOrBackendUrl(details.url) && (details.url.startsWith("http://") || details.url.startsWith("https://"))) {
      for (const rule of matchReplaceRules) {
        if (!rule.enabled || rule.phase !== "url" || !rule.match) continue;
        const rewritten = applyMatchReplaceText(details.url, rule);
        if (
          rewritten !== details.url &&
          (rewritten.startsWith("http://") || rewritten.startsWith("https://"))
        ) {
          callback({ redirectURL: rewritten });
          return;
        }
      }
    }

    if (
      httpsOnly &&
      details.resourceType === "mainFrame" &&
      details.url.startsWith("http://") &&
      !isLocalHostUrl(details.url)
    ) {
      callback({ redirectURL: details.url.replace(/^http:\/\//i, "https://") });
      return;
    }

    callback({ cancel: false });
  });

  // 3. Telemetry & Referrer Stripping + UA Profile + Request Match&Replace + Live Proxy Intercept + WS handshake logging
  ses.webRequest.onBeforeSendHeaders((details, callback) => {
    let reqHeaders: Record<string, string | string[]> = { ...details.requestHeaders };

    // Remove Chrome telemetry header
    delete reqHeaders["X-Client-Data"];

    // Strip cross-site Referer
    if (stripReferer && reqHeaders.Referer && details.url.startsWith("http")) {
      try {
        const refOrigin = new URL(String(reqHeaders.Referer)).origin;
        const targetOrigin = new URL(details.url).origin;
        if (refOrigin !== targetOrigin) {
          delete reqHeaders.Referer;
        }
      } catch {
        delete reqHeaders.Referer;
      }
    }

    const customUa = UA_PROFILES[uaProfile];
    if (customUa) {
      reqHeaders["User-Agent"] = customUa;
    }

    if (!isInternalAppOrBackendUrl(details.url)) {
      reqHeaders = applyHeaderRules(reqHeaders, "request-header");
    }

    // Log WebSocket upgrade/handshake attempts
    if (
      (details.url.startsWith("ws://") ||
        details.url.startsWith("wss://") ||
        details.resourceType === "webSocket") &&
      shellView &&
      !shellView.webContents.isDestroyed()
    ) {
      let host = "";
      try {
        host = new URL(details.url).host;
      } catch {
        host = details.url;
      }
      shellView.webContents.send("redloop:ws-event", {
        id: `ws-${wsSeq++}`,
        tabId: tabIdForPartition || findTabIdByWebContentsId(details.webContentsId) || activeTabId || "tab-1",
        ts: new Date().toISOString(),
        url: details.url,
        host,
        phase: "handshake",
        status: 101,
        headers: sanitizeHeaderMap(reqHeaders),
      });
    }

    const isHttpTarget = details.url.startsWith("http://") || details.url.startsWith("https://");
    const shouldHoldForIntercept =
      interceptEnabled &&
      isHttpTarget &&
      !isInternalAppOrBackendUrl(details.url) &&
      !interceptedSeenIds.has(details.id) &&
      (interceptAllResources ||
        details.resourceType === "mainFrame" ||
        details.resourceType === "subFrame" ||
        details.resourceType === "xhr") &&
      matchesInterceptScope(details.url);

    if (shouldHoldForIntercept && shellView && !shellView.webContents.isDestroyed()) {
      interceptedSeenIds.add(details.id);
      if (interceptedSeenIds.size > 1500) interceptedSeenIds.clear();
      const requestId = `int-${details.id}-${Date.now()}`;
      const resolvedTabId =
        tabIdForPartition ||
        findTabIdByWebContentsId(details.webContentsId) ||
        activeTabId ||
        "tab-1";
      const headerRecord: Record<string, string> = {};
      for (const [k, v] of Object.entries(reqHeaders)) {
        headerRecord[k] = Array.isArray(v) ? v.join(", ") : String(v);
      }

      const timer = setTimeout(() => {
        const h = interceptHolders.get(requestId);
        if (h) {
          interceptHolders.delete(requestId);
          h.callback({ cancel: false, requestHeaders: h.reqHeaders });
        }
      }, 120_000);

      interceptHolders.set(requestId, {
        requestId,
        url: details.url,
        reqHeaders,
        callback: (resp) => {
          if (!resp.cancel && isHttpTarget) {
            if (pendingReqMeta.size > 600) pendingReqMeta.clear();
            pendingReqMeta.set(details.id, {
              startMs: Date.now(),
              requestHeaders: sanitizeHeaderMap(resp.requestHeaders || reqHeaders),
            });
          }
          callback(resp);
        },
        timer,
      });

      shellView.webContents.send("redloop:intercept-request", {
        requestId,
        tabId: resolvedTabId,
        ts: new Date().toISOString(),
        method: details.method || "GET",
        url: details.url,
        resourceType: details.resourceType,
        headers: headerRecord,
      });
      return;
    }

    if (isHttpTarget) {
      if (pendingReqMeta.size > 600) {
        pendingReqMeta.clear();
      }
      pendingReqMeta.set(details.id, {
        startMs: Date.now(),
        requestHeaders: sanitizeHeaderMap(reqHeaders),
      });
    }

    callback({ requestHeaders: reqHeaders });
  });

  // 3b. Match & Replace Response Header Rules
  ses.webRequest.onHeadersReceived((details, callback) => {
    if (
      !isInternalAppOrBackendUrl(details.url) &&
      details.responseHeaders &&
      matchReplaceRules.some((r) => r.enabled && r.phase === "response-header")
    ) {
      const updated = applyHeaderRules(details.responseHeaders, "response-header");
      callback({ responseHeaders: updated });
      return;
    }
    callback({ cancel: false });
  });

  // 4. Header Audit, Passive HTTP History & Live Traffic Capture
  ses.webRequest.onCompleted((details) => {
    const meta = pendingReqMeta.get(details.id);
    pendingReqMeta.delete(details.id);

    if (!details.url.startsWith("http://") && !details.url.startsWith("https://")) {
      return;
    }
    if (
      details.url.startsWith("http://127.0.0.1:8080") ||
      details.url.startsWith("http://localhost:8080")
    ) {
      return;
    }

    const resolvedTabId =
      tabIdForPartition ||
      findTabIdByWebContentsId(details.webContentsId) ||
      activeTabId ||
      "tab-1";

    if (details.resourceType === "mainFrame" && details.responseHeaders) {
      const audit = auditMainFrameHeaders(
        resolvedTabId,
        details.url,
        details.responseHeaders,
      );
      shellView?.webContents.send("redloop:page-audit", audit);
    }

    if (shellView && !shellView.webContents.isDestroyed()) {
      let host = "";
      let parsedPath = "/";
      try {
        const u = new URL(details.url);
        host = u.host;
        parsedPath = `${u.pathname}${u.search}`;
      } catch {
        parsedPath = details.url;
      }

      const respHeadersClean = sanitizeHeaderMap(details.responseHeaders);
      const mimeType =
        respHeadersClean["content-type"] ||
        respHeadersClean["Content-Type"] ||
        details.resourceType;
      const durationMs = meta ? Math.max(0, Date.now() - meta.startMs) : 0;

      shellView.webContents.send("redloop:http-history", {
        id: `http-${trafficSeq}`,
        tabId: resolvedTabId,
        ts: new Date().toISOString(),
        method: details.method || "GET",
        url: details.url,
        host,
        path: parsedPath,
        status: details.statusCode,
        resourceType: details.resourceType,
        mimeType: String(mimeType).split(";")[0].trim(),
        durationMs,
        requestHeaders: meta?.requestHeaders ?? {},
        responseHeaders: respHeadersClean,
      });

      if (captureEnabled) {
        shellView.webContents.send("redloop:traffic-event", {
          id: `cap-${trafficSeq}`,
          tabId: resolvedTabId,
          ts: new Date().toISOString(),
          method: details.method || "GET",
          url: details.url,
          path: host ? `${host}${parsedPath}` : parsedPath,
          status: details.statusCode,
          resourceType: details.resourceType,
          role: partition.includes("iso") ? "isolated_session" : "browser_user",
          actor: partition.includes("iso") ? "sandbox-tab" : "redloop-browser",
          note: details.responseHeaders
            ? sanitizeHeadersForCapture(details.responseHeaders)
            : "",
        });
      }
      trafficSeq += 1;
    }
  });

  // 5. Safe Download Manager + Automatic SHA-256 Hash Calculation
  ses.on("will-download", (_event, item) => {
    const filename = path.basename(item.getFilename() || "download.bin");
    const safeDest = path.join(app.getPath("downloads"), filename);
    item.setSavePath(safeDest);

    item.once("done", (_e, state) => {
      let sha256: string | undefined;
      if (state === "completed" && fs.existsSync(safeDest)) {
        try {
          const data = fs.readFileSync(safeDest);
          sha256 = crypto.createHash("sha256").update(data).digest("hex");
        } catch {
          sha256 = undefined;
        }
      }
      if (shellView && !shellView.webContents.isDestroyed()) {
        shellView.webContents.send("redloop:download-event", {
          filename,
          state: state === "completed" ? "completed" : state === "cancelled" ? "cancelled" : "interrupted",
          bytes: item.getTotalBytes(),
          sha256,
          savePath: safeDest,
        });
      }
    });
  });
}

function findTabIdByWebContentsId(wcId?: number): string | null {
  if (!wcId) return null;
  for (const [tabId, rec] of siteTabs.entries()) {
    if (!rec.view.webContents.isDestroyed() && rec.view.webContents.id === wcId) {
      return tabId;
    }
  }
  return null;
}

function layoutViews() {
  if (!mainWindow || !shellView) return;
  const [width, height] = mainWindow.getContentSize();
  shellView.setBounds({ x: 0, y: 0, width, height });

  for (const [tabId, rec] of siteTabs.entries()) {
    const shouldShow =
      tabId === activeTabId && activeIsWebTab && !overlayOpen;
    if (shouldShow) {
      rec.view.setBounds({
        x: 0,
        y: headerHeight,
        width,
        height: Math.max(0, height - headerHeight),
      });
      rec.view.setVisible(true);
    } else {
      rec.view.setVisible(false);
    }
  }
}

function emitTabState(rec: SiteTabRecord) {
  if (!shellView || shellView.webContents.isDestroyed()) return;
  const nav = rec.view.webContents.navigationHistory;
  shellView.webContents.send("redloop:tab-state", {
    tabId: rec.tabId,
    url: rec.url,
    title: rec.title,
    canGoBack: nav.canGoBack(),
    canGoForward: nav.canGoForward(),
    isLoading: rec.isLoading,
    isolated: rec.isolated,
  });
}

function getOrCreateSiteTab(tabId: string, isolated: boolean): SiteTabRecord {
  const existing = siteTabs.get(tabId);
  if (existing && !existing.view.webContents.isDestroyed()) {
    return existing;
  }

  const partition = isolated
    ? `redloop-iso-${tabId}-${Date.now()}`
    : "persist:redloop-default";
  attachSessionHooks(partition, isolated ? tabId : undefined);

  const view = new WebContentsView({
    webPreferences: {
      partition,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  const rec: SiteTabRecord = {
    tabId,
    view,
    partition,
    isolated,
    url: "",
    title: "Loading...",
    isLoading: false,
  };

  view.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("http://") || url.startsWith("https://")) {
      shellView?.webContents.send("redloop:open-new-tab", {
        url,
        isolated,
      });
    }
    return { action: "deny" };
  });

  view.webContents.on("did-start-loading", () => {
    rec.isLoading = true;
    emitTabState(rec);
  });

  view.webContents.on("did-stop-loading", () => {
    rec.isLoading = false;
    rec.url = view.webContents.getURL() || rec.url;
    rec.title = view.webContents.getTitle() || rec.title;
    emitTabState(rec);
  });

  view.webContents.on("did-fail-load", (_e, errorCode, _desc, validatedUrl, isMainFrame) => {
    if (!isMainFrame || errorCode === -3) return;
    rec.isLoading = false;
    rec.url = validatedUrl || rec.url;
    emitTabState(rec);
  });

  view.webContents.on("did-navigate", (_e, url) => {
    rec.url = url;
    emitTabState(rec);
  });

  view.webContents.on("did-navigate-in-page", (_e, url) => {
    rec.url = url;
    emitTabState(rec);
  });

  view.webContents.on("page-title-updated", (_e, title) => {
    rec.title = title;
    emitTabState(rec);
  });

  mainWindow?.contentView.addChildView(view);
  view.setVisible(false);
  siteTabs.set(tabId, rec);
  if (activeProxyConfig.mode !== "direct") {
    session.fromPartition(partition).setProxy(activeProxyConfig).catch(() => {});
  }
  return rec;
}

function createWindow() {
  mainWindow = new BaseWindow({
    width: 1400,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    title: "RedLoop — Cyber Security Browser",
    backgroundColor: "#09090b",
  });

  shellView = new WebContentsView({
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  // Lock the RedLoop shell frame strictly to its trusted origin, routing external links into new RedLoop tabs
  shellView.webContents.on("will-navigate", (event, targetUrl) => {
    const allowedPrefix = DEV_UI_URL || "app://redloop";
    if (!targetUrl.startsWith(allowedPrefix)) {
      event.preventDefault();
      if (targetUrl.startsWith("http://") || targetUrl.startsWith("https://")) {
        shellView?.webContents.send("redloop:open-new-tab", { url: targetUrl });
      }
    }
  });
  shellView.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("http://") || url.startsWith("https://")) {
      shellView?.webContents.send("redloop:open-new-tab", { url });
    }
    return { action: "deny" };
  });

  mainWindow.contentView.addChildView(shellView);
  shellView.webContents.loadURL(DEV_UI_URL || "app://redloop/");

  mainWindow.on("resize", layoutViews);
  mainWindow.on("closed", () => {
    for (const rec of siteTabs.values()) {
      if (!rec.view.webContents.isDestroyed()) {
        rec.view.webContents.close();
      }
    }
    siteTabs.clear();
    mainWindow = null;
    shellView = null;
  });

  layoutViews();
}

ipcMain.handle(
  "browser:navigate",
  async (
    _evt,
    args: { tabId: string; url: string; isolated?: boolean },
  ) => {
    let targetUrl = (args.url || "").trim();
    if (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://")) {
      return { ok: false, error: "Only http:// and https:// URLs are supported." };
    }
    if (httpsOnly && targetUrl.startsWith("http://") && !isLocalHostUrl(targetUrl)) {
      targetUrl = targetUrl.replace(/^http:\/\//i, "https://");
    }
    const rec = getOrCreateSiteTab(args.tabId, Boolean(args.isolated));
    rec.url = targetUrl;
    activeTabId = args.tabId;
    activeIsWebTab = true;
    layoutViews();
    await rec.view.webContents.loadURL(targetUrl);
    return { ok: true };
  },
);

ipcMain.handle(
  "browser:set-active-view",
  (
    _evt,
    args: {
      tabId: string;
      isWebTab: boolean;
      overlayOpen: boolean;
      headerHeight?: number;
    },
  ) => {
    activeTabId = args.tabId;
    activeIsWebTab = args.isWebTab;
    overlayOpen = args.overlayOpen;
    if (typeof args.headerHeight === "number" && args.headerHeight > 50) {
      headerHeight = Math.round(args.headerHeight);
    }
    layoutViews();
    return { ok: true };
  },
);

ipcMain.handle("browser:close-tab", (_evt, args: { tabId: string }) => {
  const rec = siteTabs.get(args.tabId);
  if (rec) {
    mainWindow?.contentView.removeChildView(rec.view);
    if (!rec.view.webContents.isDestroyed()) {
      rec.view.webContents.close();
    }
    siteTabs.delete(args.tabId);
  }
  layoutViews();
  return { ok: true };
});

ipcMain.handle("browser:back", (_evt, args: { tabId: string }) => {
  const rec = siteTabs.get(args.tabId);
  if (rec && rec.view.webContents.navigationHistory.canGoBack()) {
    rec.view.webContents.navigationHistory.goBack();
  }
  return { ok: true };
});

ipcMain.handle("browser:forward", (_evt, args: { tabId: string }) => {
  const rec = siteTabs.get(args.tabId);
  if (rec && rec.view.webContents.navigationHistory.canGoForward()) {
    rec.view.webContents.navigationHistory.goForward();
  }
  return { ok: true };
});

ipcMain.handle("browser:reload", (_evt, args: { tabId: string }) => {
  const rec = siteTabs.get(args.tabId);
  if (rec) {
    rec.view.webContents.reload();
  }
  return { ok: true };
});

ipcMain.handle("browser:devtools", (_evt, args: { tabId: string }) => {
  const rec = siteTabs.get(args.tabId);
  if (rec) {
    if (rec.view.webContents.isDevToolsOpened()) {
      rec.view.webContents.closeDevTools();
    } else {
      rec.view.webContents.openDevTools({ mode: "right" });
    }
  } else {
    shellView?.webContents.openDevTools({ mode: "detach" });
  }
  return { ok: true };
});

ipcMain.handle("browser:set-capture", (_evt, args: { enabled: boolean }) => {
  captureEnabled = Boolean(args.enabled);
  return { ok: true, captureEnabled };
});

ipcMain.handle("browser:set-block-trackers", (_evt, args: { enabled: boolean }) => {
  blockTrackers = Boolean(args.enabled);
  return { ok: true, blockTrackers };
});

ipcMain.handle(
  "browser:set-shield-settings",
  (
    _evt,
    args: {
      blockTrackers?: boolean;
      httpsOnly?: boolean;
      stripReferer?: boolean;
      uaProfile?: "default" | "hardened" | "mobile";
    },
  ) => {
    if (typeof args.blockTrackers === "boolean") blockTrackers = args.blockTrackers;
    if (typeof args.httpsOnly === "boolean") httpsOnly = args.httpsOnly;
    if (typeof args.stripReferer === "boolean") stripReferer = args.stripReferer;
    if (args.uaProfile && args.uaProfile in UA_PROFILES) uaProfile = args.uaProfile;
    return {
      ok: true,
      blockTrackers,
      httpsOnly,
      stripReferer,
      uaProfile,
    };
  },
);

ipcMain.handle(
  "browser:set-proxy",
  async (
    _evt,
    args: { mode: "direct" | "tor" | "custom"; customRules?: string },
  ) => {
    const partitions = new Set<string>(["persist:redloop-default"]);
    for (const rec of siteTabs.values()) {
      partitions.add(rec.partition);
    }
    let config: Electron.ProxyConfig = { mode: "direct" };
    if (args.mode === "tor") {
      config = {
        mode: "fixed_servers",
        proxyRules: "socks5://127.0.0.1:9050",
        proxyBypassRules: "<local>",
      };
    } else if (args.mode === "custom" && args.customRules?.trim()) {
      const raw = args.customRules.trim();
      const normalized =
        raw.includes("=") || raw.includes("://")
          ? raw
          : `http=${raw};https=${raw}`;
      config = {
        mode: "fixed_servers",
        proxyRules: normalized,
        proxyBypassRules: "<local>",
      };
    }
    activeProxyConfig = config;

    await Promise.all(
      Array.from(partitions).map((p) => session.fromPartition(p).setProxy(config)),
    );
    return { ok: true, mode: args.mode };
  },
);

ipcMain.handle(
  "browser:set-intercept",
  (
    _evt,
    args: {
      enabled: boolean;
      allResources?: boolean;
      scopeHosts?: string[];
    },
  ) => {
    interceptEnabled = Boolean(args.enabled);
    if (typeof args.allResources === "boolean") {
      interceptAllResources = args.allResources;
    }
    if (Array.isArray(args.scopeHosts)) {
      interceptScopeHosts = args.scopeHosts;
    }
    if (!interceptEnabled) {
      flushAllIntercepts();
    }
    return {
      ok: true,
      interceptEnabled,
      interceptAllResources,
      pending: interceptHolders.size,
    };
  },
);

ipcMain.handle(
  "browser:intercept-resolve",
  (
    _evt,
    args: {
      requestId: string;
      action: "forward" | "drop";
      headers?: Record<string, string>;
    },
  ) => {
    const holder = interceptHolders.get(args.requestId);
    if (!holder) {
      return { ok: false, reason: "Request already resolved or timed out" };
    }
    clearTimeout(holder.timer);
    interceptHolders.delete(args.requestId);
    if (args.action === "drop") {
      holder.callback({ cancel: true });
    } else {
      const nextHeaders: Record<string, string | string[]> = args.headers
        ? { ...args.headers }
        : holder.reqHeaders;
      holder.callback({ cancel: false, requestHeaders: nextHeaders });
    }
    return { ok: true, pending: interceptHolders.size };
  },
);

ipcMain.handle("browser:intercept-forward-all", () => {
  flushAllIntercepts();
  return { ok: true, pending: 0 };
});

ipcMain.handle(
  "browser:set-match-replace",
  (_evt, args: { rules: MatchReplaceRule[] }) => {
    matchReplaceRules = Array.isArray(args.rules) ? args.rules.slice(0, 100) : [];
    return { ok: true, count: matchReplaceRules.length };
  },
);

ipcMain.handle(
  "browser:inspect-cookies",
  async (_evt, args: { tabId: string; url: string }) => {
    const rec = siteTabs.get(args.tabId);
    const ses = session.fromPartition(rec?.partition || "persist:redloop-default");
    const list = await ses.cookies.get({ url: args.url });
    return {
      total: list.length,
      noHttpOnly: list.filter((c) => !c.httpOnly).length,
      noSecure: list.filter((c) => !c.secure).length,
      noSameSite: list.filter((c) => !c.sameSite || c.sameSite === "unspecified").length,
      cookies: list.slice(0, 12).map((c) => ({
        name: c.name,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: String(c.sameSite || "unspecified"),
      })),
    };
  },
);

ipcMain.handle(
  "browser:clear-site-data",
  async (_evt, args: { tabId: string; url: string }) => {
    const rec = siteTabs.get(args.tabId);
    const ses = session.fromPartition(rec?.partition || "persist:redloop-default");
    try {
      const origin = new URL(args.url).origin;
      await ses.clearStorageData({ origin });
    } catch {
      await ses.clearStorageData();
    }
    await ses.clearCache();
    return { ok: true };
  },
);

app.whenReady().then(async () => {
  if (!DEV_UI_URL) {
    registerAppProtocol();
  }
  await ensureBackendRunning();
  attachSessionHooks("persist:redloop-default");
  createWindow();

  app.on("activate", () => {
    if (!mainWindow) createWindow();
  });
});

app.on("before-quit", () => {
  flushAllIntercepts();
  if (embeddedBackendProc && !embeddedBackendProc.killed) {
    if (process.platform === "win32" && embeddedBackendProc.pid) {
      try {
        spawn("taskkill", ["/pid", String(embeddedBackendProc.pid), "/T", "/F"], {
          stdio: "ignore",
          windowsHide: true,
        });
      } catch {
        embeddedBackendProc.kill();
      }
    } else {
      embeddedBackendProc.kill("SIGTERM");
    }
    embeddedBackendProc = null;
  }
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});
