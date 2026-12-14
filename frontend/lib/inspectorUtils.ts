"use client";

import type { DesktopHttpHistoryEvent } from "./desktopBridge";
import type {
  InspectorEventLog,
  OrganizerItem,
  PassiveIssue,
} from "./inspectorStore";

export type DecoderOp =
  | "b64_enc"
  | "b64_dec"
  | "url_enc"
  | "url_dec"
  | "html_enc"
  | "html_dec"
  | "hex_enc"
  | "hex_dec"
  | "bin_enc"
  | "bin_dec"
  | "unicode_esc"
  | "unicode_unesc"
  | "jwt_dec"
  | "json_pretty"
  | "sha1"
  | "sha256"
  | "sha512";

export function parseHeaderLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

export function formatHeaderLines(headers: Record<string, string>): string {
  return Object.entries(headers || {})
    .filter(([k]) => !k.startsWith(":"))
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

export function extractQueryParams(rawUrl: string): { key: string; value: string }[] {
  try {
    const u = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`);
    const out: { key: string; value: string }[] = [];
    u.searchParams.forEach((value, key) => {
      out.push({ key, value });
    });
    return out;
  } catch {
    return [];
  }
}

export function buildCurlCommand(
  method: string,
  url: string,
  headersText: string,
  bodyText: string,
): string {
  const esc = (s: string) => s.replace(/'/g, `'\\''`);
  const parts = [`curl -i -s -X ${method.toUpperCase()} '${esc(url)}'`];
  const headers = parseHeaderLines(headersText);
  for (const [k, v] of Object.entries(headers)) {
    parts.push(`  -H '${esc(`${k}: ${v}`)}'`);
  }
  if (bodyText.trim() && method.toUpperCase() !== "GET" && method.toUpperCase() !== "HEAD") {
    parts.push(`  --data-raw '${esc(bodyText)}'`);
  }
  return parts.join(" \\\n");
}

function encodeBase64Utf8(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Utf8(b64: string): string {
  const normalized = b64.trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const bin = atob(normalized + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function digestHex(algo: "SHA-1" | "SHA-256" | "SHA-512", input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const buf = await crypto.subtle.digest(algo, data);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function runDecoderTransform(input: string, op: DecoderOp): Promise<string> {
  if (op === "b64_enc") return encodeBase64Utf8(input);
  if (op === "b64_dec") return decodeBase64Utf8(input);
  if (op === "url_enc") return encodeURIComponent(input);
  if (op === "url_dec") return decodeURIComponent(input);
  if (op === "html_enc") {
    return input
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }
  if (op === "html_dec") {
    return input
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&amp;/g, "&");
  }
  if (op === "hex_enc") {
    return Array.from(new TextEncoder().encode(input))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
  }
  if (op === "hex_dec") {
    const clean = input.replace(/[^0-9a-fA-F]/g, "");
    if (clean.length % 2 !== 0) throw new Error("Hex string must have an even number of digits.");
    const bytes = new Uint8Array(clean.length / 2);
    for (let i = 0; i < clean.length; i += 2) {
      bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
    }
    return new TextDecoder().decode(bytes);
  }
  if (op === "bin_enc") {
    return Array.from(new TextEncoder().encode(input))
      .map((b) => b.toString(2).padStart(8, "0"))
      .join(" ");
  }
  if (op === "bin_dec") {
    const clean = input.replace(/[^01]/g, "");
    if (clean.length % 8 !== 0) throw new Error("Binary bitstring must be a multiple of 8 bits.");
    const bytes = new Uint8Array(clean.length / 8);
    for (let i = 0; i < clean.length; i += 8) {
      bytes[i / 8] = parseInt(clean.slice(i, i + 8), 2);
    }
    return new TextDecoder().decode(bytes);
  }
  if (op === "unicode_esc") {
    return Array.from(input)
      .map((ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`)
      .join("");
  }
  if (op === "unicode_unesc") {
    return input.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16)),
    );
  }
  if (op === "jwt_dec") {
    const parts = input.trim().split(".");
    if (parts.length < 2) throw new Error("Input does not look like a JWT (expected header.payload.sig).");
    const hdr = JSON.parse(decodeBase64Utf8(parts[0]));
    const pay = JSON.parse(decodeBase64Utf8(parts[1]));
    return JSON.stringify(
      {
        header: hdr,
        payload: pay,
        signatureB64Url: parts[2] || "",
      },
      null,
      2,
    );
  }
  if (op === "json_pretty") {
    return JSON.stringify(JSON.parse(input), null, 2);
  }
  if (op === "sha1") return digestHex("SHA-1", input);
  if (op === "sha256") return digestHex("SHA-256", input);
  if (op === "sha512") return digestHex("SHA-512", input);
  return input;
}

export type LineDiffRow = {
  type: "same" | "add" | "del" | "mod";
  leftNum: string;
  rightNum: string;
  leftText: string;
  rightText: string;
};

export function computeLineDiff(a: string, b: string): LineDiffRow[] {
  const la = a.split("\n");
  const lb = b.split("\n");
  const max = Math.max(la.length, lb.length);
  const rows: LineDiffRow[] = [];
  for (let i = 0; i < max; i += 1) {
    const left = la[i];
    const right = lb[i];
    if (left === right) {
      rows.push({ type: "same", leftNum: String(i + 1), rightNum: String(i + 1), leftText: left ?? "", rightText: right ?? "" });
    } else if (left === undefined) {
      rows.push({ type: "add", leftNum: "", rightNum: String(i + 1), leftText: "", rightText: right });
    } else if (right === undefined) {
      rows.push({ type: "del", leftNum: String(i + 1), rightNum: "", leftText: left, rightText: "" });
    } else {
      rows.push({ type: "mod", leftNum: String(i + 1), rightNum: String(i + 1), leftText: left, rightText: right });
    }
  }
  return rows;
}

export type WordDiffSpan = {
  type: "same" | "add" | "del";
  text: string;
};

export function computeWordDiff(a: string, b: string): WordDiffSpan[] {
  const ta = a.split(/(\s+)/);
  const tb = b.split(/(\s+)/);
  // Bounded LCS for crisp UI responsiveness
  if (ta.length * tb.length > 90_000) {
    return [
      { type: "del", text: a.slice(0, 4000) },
      { type: "add", text: b.slice(0, 4000) },
    ];
  }
  const n = ta.length;
  const m = tb.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i][j] = ta[i] === tb[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const out: WordDiffSpan[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (ta[i] === tb[j]) {
      out.push({ type: "same", text: ta[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ type: "del", text: ta[i] });
      i += 1;
    } else {
      out.push({ type: "add", text: tb[j] });
      j += 1;
    }
  }
  while (i < n) {
    out.push({ type: "del", text: ta[i++] });
  }
  while (j < m) {
    out.push({ type: "add", text: tb[j++] });
  }
  return out;
}

export type HexDiffRow = {
  offset: string;
  hexA: string;
  asciiA: string;
  hexB: string;
  asciiB: string;
  changed: boolean;
};

export function computeHexDiff(a: string, b: string): HexDiffRow[] {
  const bytesA = new TextEncoder().encode(a.slice(0, 8192));
  const bytesB = new TextEncoder().encode(b.slice(0, 8192));
  const maxLen = Math.max(bytesA.length, bytesB.length);
  const rows: HexDiffRow[] = [];
  for (let off = 0; off < maxLen; off += 16) {
    let hexA = "";
    let ascA = "";
    let hexB = "";
    let ascB = "";
    let changed = false;
    for (let k = 0; k < 16; k += 1) {
      const ba = bytesA[off + k];
      const bb = bytesB[off + k];
      if (ba !== bb) changed = true;
      hexA += ba !== undefined ? `${ba.toString(16).padStart(2, "0")} ` : "   ";
      hexB += bb !== undefined ? `${bb.toString(16).padStart(2, "0")} ` : "   ";
      ascA += ba !== undefined ? (ba >= 32 && ba <= 126 ? String.fromCharCode(ba) : ".") : " ";
      ascB += bb !== undefined ? (bb >= 32 && bb <= 126 ? String.fromCharCode(bb) : ".") : " ";
    }
    rows.push({
      offset: off.toString(16).padStart(6, "0"),
      hexA: hexA.trimEnd(),
      asciiA: ascA,
      hexB: hexB.trimEnd(),
      asciiB: ascB,
      changed,
    });
  }
  return rows;
}

export function triggerDownloadFile(filename: string, content: string, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function exportHttpCsv(rows: DesktopHttpHistoryEvent[]): string {
  const header = "timestamp,method,status,host,path,resourceType,mimeType,durationMs";
  const esc = (s: string) => `"${String(s ?? "").replace(/"/g, '""')}"`;
  const lines = rows.map((r) =>
    [r.ts, r.method, r.status, r.host, r.path, r.resourceType, r.mimeType, r.durationMs]
      .map((x) => esc(String(x)))
      .join(","),
  );
  return [header, ...lines].join("\n");
}

export function exportAuditMarkdown(issues: PassiveIssue[]): string {
  const lines = [
    "# RedLoop Passive Security Audit Report",
    "",
    `Generated: ${new Date().toISOString()}`,
    `Total Passive Findings: ${issues.length}`,
    "",
  ];
  for (const iss of issues) {
    lines.push(`## [${iss.severity.toUpperCase()}] ${iss.title}`);
    lines.push(`- **Target:** \`${iss.method} ${iss.url}\``);
    lines.push(`- **Category:** ${iss.category} (${iss.source})`);
    lines.push(`- **Detail:** ${iss.detail}`);
    if (iss.evidence) lines.push(`- **Evidence:** \`${iss.evidence}\``);
    lines.push(`- **Remediation:** ${iss.remediation}`);
    lines.push("");
  }
  return lines.join("\n");
}

export function exportOrganizerMarkdown(items: OrganizerItem[]): string {
  const lines = [
    "# RedLoop Organizer Saved Requests Report",
    "",
    `Generated: ${new Date().toISOString()}`,
    `Saved Requests: ${items.length}`,
    "",
  ];
  for (const it of items) {
    lines.push(`## ${it.label || it.url} [${it.severity.toUpperCase()}]`);
    lines.push(`- **Request:** \`${it.method} ${it.url}\` (HTTP ${it.status || "—"})`);
    if (it.tags.length > 0) lines.push(`- **Tags:** ${it.tags.join(", ")}`);
    if (it.notes) lines.push(`- **Notes:** ${it.notes}`);
    lines.push("");
  }
  return lines.join("\n");
}

export function exportEventsJsonl(logs: InspectorEventLog[]): string {
  return logs.map((l) => JSON.stringify(l)).join("\n");
}
