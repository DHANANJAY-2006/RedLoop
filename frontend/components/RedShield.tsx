"use client";

import { useMemo, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";
import { RevealSection } from "./RevealSection";

type ShieldMode = "code" | "dependencies" | "url" | "github";
type Depth = "basic" | "major" | "deep";
type Focus = "all" | "breach" | "bug";
type FailOn = "critical" | "high" | "medium" | "none";
type TriageFilter = "all" | "show" | "review";
type SeverityFilter = "all" | "critical" | "high" | "medium" | "low";
type EvidenceTab = "sarif" | "cyclonedx" | "openvex" | "fix_brief";
type FindingStatus = "open" | "accepted" | "suppressed" | "fixed";

type ShieldFinding = {
  id: string;
  fingerprint: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  triage: "show" | "review" | "hide";
  confidence: string;
  evidence_strength: string;
  description: string;
  remediation: string;
  file?: string | null;
  line?: number | null;
  snippet?: string | null;
  package_name?: string | null;
  package_version?: string | null;
  fixed_version?: string | null;
  references?: string[];
  cwe?: string | null;
  baselined?: boolean;
};

type ShieldResponse = {
  mode: ShieldMode;
  target: string;
  steps: string[];
  findings: ShieldFinding[];
  all_findings_count: number;
  triage_summary: { show: number; review: number; hide: number };
  policy: {
    status: "PASS" | "FAIL";
    fail_on: string;
    counts: Record<string, number>;
    reasons: string[];
    risk_score: number;
  };
  evidence: {
    sarif: Record<string, unknown>;
    cyclonedx: Record<string, unknown>;
    openvex: Record<string, unknown>;
    fix_brief: string;
  };
};

type ModeMeta = {
  id: ShieldMode;
  name: string;
  badge: string;
  headline: string;
  summary: string;
  pillars: { title: string; detail: string }[];
  quickLabel: string;
};

const MODES: ModeMeta[] = [
  {
    id: "code",
    name: "Code Audit",
    badge: "SAST",
    headline: "Static Source & Secret Analysis",
    summary:
      "Scans pasted source code line-by-line for hardcoded secrets, injection sinks, unsafe deserialization, weak cryptography, and exposed stack traces.",
    pillars: [
      {
        title: "Secrets & Keys",
        detail: "Detects AWS IAM keys (AKIA...), PEM private keys, and hardcoded tokens/passwords.",
      },
      {
        title: "Injection & RCE Sinks",
        detail: "Flags SQL f-strings/concatenation, eval(), shell=True commands, pickle/yaml.load, and path traversal.",
      },
      {
        title: "Depth & Focus Controls",
        detail: "Tune scan depth (basic / major / deep) and focus (breach vs bug) with CWE mapping.",
      },
    ],
    quickLabel: "Run Code Audit on Sample",
  },
  {
    id: "dependencies",
    name: "Dependencies",
    badge: "OSV",
    headline: "Supply-Chain CVE Matching & Noise Triage",
    summary:
      "Parses npm (package.json) and Python (requirements.txt) manifests, queries OSV.dev in batch, scores supply-chain risk, and surfaces upgrade versions.",
    pillars: [
      {
        title: "Live OSV.dev Lookup",
        detail: "Queries OSV batch API across parsed package names and versions to catch known advisories.",
      },
      {
        title: "Actionable Noise Triage",
        detail: "Separates direct high/critical issues (Show) from lower-signal advisories (Review / Hide).",
      },
      {
        title: "CycloneDX 1.5 SBOM",
        detail: "Generates a downloadable CycloneDX 1.5 bill of materials with purl identifiers and fix versions.",
      },
    ],
    quickLabel: "Run OSV Scan on Sample",
  },
  {
    id: "url",
    name: "Live Probe",
    badge: "HTTP",
    headline: "Blackbox HTTP & Smoke Security Probing",
    summary:
      "Probes live web endpoints for missing browser security headers, CORS misconfigurations, exposed dotfiles, and error leaks — with built-in SSRF protection.",
    pillars: [
      {
        title: "Headers & CORS Reflection",
        detail: "Audits HSTS, CSP, X-Frame-Options, nosniff, and untrusted Origin reflection with credentials.",
      },
      {
        title: "Exposed Paths & Error Leaks",
        detail: "Checks /.env, /.git/config, /openapi.json, /robots.txt, and malformed-input 500 tracebacks.",
      },
      {
        title: "SSRF Guard + Sandbox (/t)",
        detail: "Blocks private/loopback/link-local IPs on external URLs, or safely probes RedLoop's /t target.",
      },
    ],
    quickLabel: "Probe Internal Sandbox (/t)",
  },
  {
    id: "github",
    name: "GitHub Audit",
    badge: "POSTURE",
    headline: "Repository Posture & CI Workflow Audit",
    summary:
      "Inspects public GitHub repositories for security configuration gaps, secret scanning status, and risky patterns inside .github/workflows YAML files.",
    pillars: [
      {
        title: "Repo & Secret Posture",
        detail: "Reviews visibility, archive state, default branch metadata, and secret scanning enablement.",
      },
      {
        title: "Actions CI Risks",
        detail: "Detects pull_request_target triggers, unpinned @main/@master actions, and curl-pipe-shell.",
      },
      {
        title: "SARIF & OpenVEX Ready",
        detail: "Exports posture findings directly into SARIF 2.1.0, OpenVEX statements, and Markdown briefs.",
      },
    ],
    quickLabel: "Audit pallets/flask Repo",
  },
];

const CODE_SAMPLE = `import os, sqlite3, yaml

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

def login(username, password):
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    return sqlite3.connect(":memory:").execute(query).fetchone()

def load_config(raw_yaml, name):
    path = os.path.join("/app/files", name)
    cfg = yaml.load(raw_yaml)
    return open(path).read(), cfg
`;

const PKG_SAMPLE = `{
  "name": "demo-webapp",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "4.17.20",
    "axios": "0.21.1",
    "minimist": "1.2.5"
  }
}`;

const REQ_SAMPLE = `flask==2.0.1
pyyaml==5.3.1
requests==2.25.0
`;

const DEFAULT_INPUTS: Record<ShieldMode, { input: string; filename: string }> = {
  code: { input: CODE_SAMPLE, filename: "app.py" },
  dependencies: { input: PKG_SAMPLE, filename: "package.json" },
  url: { input: "sandbox", filename: "target" },
  github: { input: "pallets/flask", filename: "repo" },
};

const SEVERITY_BADGE: Record<ShieldFinding["severity"], string> = {
  critical: "border-rose-500/70 bg-rose-500/15 text-rose-300",
  high: "border-red-500/60 bg-red-500/10 text-red-300",
  medium: "border-amber-500/60 bg-amber-500/10 text-amber-300",
  low: "border-sky-500/50 bg-sky-500/10 text-sky-300",
  info: "border-zinc-700 bg-zinc-800/60 text-zinc-400",
};

const SEVERITY_BAR: Record<ShieldFinding["severity"], string> = {
  critical: "bg-rose-500",
  high: "bg-red-500",
  medium: "bg-amber-400",
  low: "bg-sky-400",
  info: "bg-zinc-600",
};

export function RedShield() {
  const [mode, setMode] = useState<ShieldMode>("code");
  const [inputs, setInputs] =
    useState<Record<ShieldMode, { input: string; filename: string }>>(DEFAULT_INPUTS);
  const [depth, setDepth] = useState<Depth>("deep");
  const [focus, setFocus] = useState<Focus>("all");
  const [failOn, setFailOn] = useState<FailOn>("high");
  const [triageFilter, setTriageFilter] = useState<TriageFilter>("all");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedFp, setExpandedFp] = useState<string | null>(null);
  const [evidenceTab, setEvidenceTab] = useState<EvidenceTab>("sarif");
  const [baselineByMode, setBaselineByMode] = useState<Partial<Record<ShieldMode, string[]>>>({});
  const [newOnly, setNewOnly] = useState(false);
  const [triageStates, setTriageStates] = useState<Record<string, FindingStatus>>({});
  const [editorOpen, setEditorOpen] = useState(true);
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resultsByMode, setResultsByMode] = useState<Partial<Record<ShieldMode, ShieldResponse>>>({});

  const activeMeta = MODES.find((m) => m.id === mode) ?? MODES[0];
  const current = inputs[mode];
  const result = resultsByMode[mode] ?? null;
  const baseline = baselineByMode[mode] ?? [];

  const updateCurrent = (patch: Partial<{ input: string; filename: string }>) => {
    setInputs((prev) => ({
      ...prev,
      [mode]: { ...prev[mode], ...patch },
    }));
  };

  const switchMode = (nextMode: ShieldMode) => {
    setMode(nextMode);
    setError(null);
    setSeverityFilter("all");
    setTriageFilter("all");
    setSearchQuery("");
    setEditorOpen(!resultsByMode[nextMode]);
    setExpandedFp(resultsByMode[nextMode]?.findings[0]?.fingerprint ?? null);
  };

  const runScan = async () => {
    if (!current.input.trim()) return;

    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/shield/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode,
          input: current.input,
          filename: current.filename,
          depth,
          focus,
          fail_on: failOn,
          baseline_fingerprints: baseline,
          new_findings_only: newOnly,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.detail ?? `Scan failed (${res.status})`);
      } else {
        const parsed = data as ShieldResponse;
        setResultsByMode((prev) => ({ ...prev, [mode]: parsed }));
        setExpandedFp(parsed.findings[0]?.fingerprint ?? null);
        setEditorOpen(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error");
    } finally {
      setLoading(false);
    }
  };

  const filteredFindings = useMemo(() => {
    if (!result) return [];
    const q = searchQuery.trim().toLowerCase();
    return result.findings.filter((f) => {
      if (triageFilter === "show" && f.triage !== "show") return false;
      if (triageFilter === "review" && f.triage === "hide") return false;
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (q) {
        const hay = `${f.title} ${f.description} ${f.file ?? ""} ${f.cwe ?? ""} ${f.package_name ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [result, triageFilter, severityFilter, searchQuery]);

  const evidencePreview = useMemo(() => {
    if (!result) return "";
    if (evidenceTab === "fix_brief") return result.evidence.fix_brief;
    return JSON.stringify(result.evidence[evidenceTab], null, 2);
  }, [result, evidenceTab]);

  const downloadEvidence = () => {
    if (!result) return;
    const fileMap: Record<EvidenceTab, { name: string; mime: string }> = {
      sarif: { name: `redloop-${mode}.sarif.json`, mime: "application/json" },
      cyclonedx: { name: `redloop-${mode}-sbom.cdx.json`, mime: "application/json" },
      openvex: { name: `redloop-${mode}-vex.json`, mime: "application/json" },
      fix_brief: { name: `redloop-${mode}-fixes.md`, mime: "text/markdown" },
    };
    const meta = fileMap[evidenceTab];
    const blob = new Blob([evidencePreview], { type: meta.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = meta.name;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyEvidence = async () => {
    if (!evidencePreview) return;
    await navigator.clipboard.writeText(evidencePreview);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="w-full space-y-6 pb-10">
      {/* Shield Overview Banner */}
      <section className="pl-fade-rise rounded-xl border border-zinc-800/90 bg-zinc-950/65 p-5 md:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="max-w-2xl space-y-2">
            <div className="inline-flex items-center gap-2 rounded-full border border-red-500/40 bg-red-500/10 px-2.5 py-0.5 text-[10px] font-mono uppercase tracking-widest text-red-300">
              <span className="h-1.5 w-1.5 rounded-full bg-red-500 animate-pulse" />
              Shield Command · AppSec Posture &amp; Release Evidence
            </div>
            <h1 className="text-xl md:text-2xl font-semibold text-zinc-100 tracking-tight">
              {activeMeta.headline}
            </h1>
            <p className="text-xs md:text-sm text-zinc-400 leading-relaxed">
              {activeMeta.summary}
            </p>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-2 gap-2 text-[11px] font-mono">
            {[
              ["01", "Ingest Target"],
              ["02", "Noise Triage"],
              ["03", "Policy Gate"],
              ["04", "SARIF / VEX"],
            ].map(([num, label]) => (
              <div
                key={num}
                className="flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900/60 px-3 py-2 text-zinc-300"
              >
                <span className="text-red-400 font-semibold">{num}</span>
                <span>{label}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Unified Scan Launcher Bar */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-950/75 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-zinc-800 bg-zinc-900/50">
          <div className="flex flex-wrap items-center gap-1.5">
            {MODES.map((m) => {
              const active = mode === m.id;
              return (
                <button
                  key={m.id}
                  onClick={() => switchMode(m.id)}
                  className={[
                    "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold border transition-all",
                    active
                      ? "border-red-500/80 bg-red-500/15 text-red-100 shadow-[0_0_20px_-6px_rgba(239,68,68,0.6)]"
                      : "border-zinc-800 bg-zinc-950/60 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200",
                  ].join(" ")}
                >
                  <span>{m.name}</span>
                  <span className="font-mono text-[10px] text-red-300/80">
                    {m.badge}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {mode === "code" && (
              <>
                <SelectGroup
                  label="Depth"
                  value={depth}
                  options={["basic", "major", "deep"]}
                  onChange={(v) => setDepth(v as Depth)}
                />
                <SelectGroup
                  label="Focus"
                  value={focus}
                  options={["all", "breach", "bug"]}
                  onChange={(v) => setFocus(v as Focus)}
                />
              </>
            )}

            <SelectGroup
              label="Gate"
              value={failOn}
              options={["critical", "high", "medium", "none"]}
              onChange={(v) => setFailOn(v as FailOn)}
            />

            {baseline.length > 0 && (
              <button
                onClick={() => setNewOnly((v) => !v)}
                className={[
                  "px-2.5 py-1 rounded border text-[11px] font-mono",
                  newOnly
                    ? "border-red-500/70 bg-red-500/10 text-red-200"
                    : "border-zinc-800 text-zinc-400 hover:text-zinc-200",
                ].join(" ")}
              >
                new-only ({baseline.length})
              </button>
            )}

            {result && (
              <button
                onClick={() => setEditorOpen((o) => !o)}
                className="px-2.5 py-1 rounded border border-zinc-800 hover:border-zinc-600 text-[11px] font-mono text-zinc-400 hover:text-zinc-200"
              >
                {editorOpen ? "Hide Input" : "Edit Input"}
              </button>
            )}

            <button
              onClick={runScan}
              disabled={loading || !current.input.trim()}
              className="px-5 py-1.5 rounded-full text-xs md:text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_28px_-6px_rgba(239,68,68,0.85)] disabled:opacity-50 transition-all"
            >
              {loading ? "Scanning..." : `Run ${activeMeta.name} →`}
            </button>
          </div>
        </div>

        {editorOpen && (
          <div className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-500">
                  Target:
                </span>
                {(mode === "code" || mode === "dependencies") && (
                  <input
                    value={current.filename}
                    onChange={(e) => updateCurrent({ filename: e.target.value })}
                    placeholder={mode === "code" ? "app.py" : "package.json"}
                    className="rounded border border-zinc-800 bg-zinc-900/80 px-2.5 py-1 font-mono text-xs text-zinc-200 focus:border-red-500/60 focus:outline-none w-44"
                  />
                )}
                {mode === "url" && (
                  <span className="text-zinc-400 font-mono text-[11px]">
                    Enter http(s):// URL or &quot;sandbox&quot; for internal /t target
                  </span>
                )}
                {mode === "github" && (
                  <span className="text-zinc-400 font-mono text-[11px]">
                    Public repository slug or GitHub URL
                  </span>
                )}
              </div>

              <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                {mode === "code" && (
                  <PresetBtn
                    label="Load Vulnerable Sample"
                    onClick={() =>
                      updateCurrent({ input: CODE_SAMPLE, filename: "app.py" })
                    }
                  />
                )}
                {mode === "dependencies" && (
                  <>
                    <PresetBtn
                      label="package.json sample"
                      onClick={() =>
                        updateCurrent({
                          input: PKG_SAMPLE,
                          filename: "package.json",
                        })
                      }
                    />
                    <PresetBtn
                      label="requirements.txt sample"
                      onClick={() =>
                        updateCurrent({
                          input: REQ_SAMPLE,
                          filename: "requirements.txt",
                        })
                      }
                    />
                  </>
                )}
                {mode === "url" && (
                  <PresetBtn
                    label="Internal Sandbox (/t)"
                    onClick={() => updateCurrent({ input: "sandbox" })}
                  />
                )}
                {mode === "github" && (
                  <>
                    <PresetBtn
                      label="pallets/flask"
                      onClick={() => updateCurrent({ input: "pallets/flask" })}
                    />
                    <PresetBtn
                      label="DHANANJAY-2006/RedLoop"
                      onClick={() =>
                        updateCurrent({ input: "DHANANJAY-2006/RedLoop" })
                      }
                    />
                  </>
                )}
              </div>
            </div>

            {mode === "code" || mode === "dependencies" ? (
              <textarea
                value={current.input}
                onChange={(e) => updateCurrent({ input: e.target.value })}
                spellCheck={false}
                rows={7}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/70 p-3 font-mono text-xs text-zinc-200 focus:border-red-500/60 focus:outline-none"
                placeholder={
                  mode === "code"
                    ? "Paste source code to scan..."
                    : "Paste package.json or requirements.txt..."
                }
              />
            ) : (
              <input
                value={current.input}
                onChange={(e) => updateCurrent({ input: e.target.value })}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/70 px-3.5 py-2.5 font-mono text-xs text-zinc-200 focus:border-red-500/60 focus:outline-none"
                placeholder={
                  mode === "url"
                    ? "https://example.com or sandbox"
                    : "owner/repo or https://github.com/owner/repo"
                }
              />
            )}
          </div>
        )}

        {error && (
          <div className="mx-4 mb-4 rounded border border-rose-900 bg-rose-950/40 px-3 py-2 text-xs text-rose-300 font-mono">
            {error}
          </div>
        )}
      </section>

      {/* Focused Single-Mode Showcase (shows ONLY the selected sub-tab's capabilities before scanning) */}
      {!result && (
        <section
          key={mode}
          className="pl-fade-rise rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-5 md:p-6 space-y-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 pb-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/40 uppercase">
                  {activeMeta.badge}
                </span>
                <h2 className="text-base md:text-lg font-semibold text-zinc-100">
                  {activeMeta.name} — What this module checks
                </h2>
              </div>
              <p className="text-xs text-zinc-400">{activeMeta.summary}</p>
            </div>

            <button
              onClick={runScan}
              disabled={loading || !current.input.trim()}
              className="px-4 py-2 rounded-full text-xs font-semibold border border-red-500/50 bg-red-500/10 hover:bg-red-500/20 text-red-200 transition-colors"
            >
              {activeMeta.quickLabel} →
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {activeMeta.pillars.map((pillar, i) => (
              <div
                key={pillar.title}
                className="rounded-lg border border-zinc-800/90 bg-zinc-900/40 p-4 space-y-1.5"
              >
                <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
                  <span className="font-mono text-[10px] text-red-400">
                    0{i + 1}
                  </span>
                  <span>{pillar.title}</span>
                </div>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  {pillar.detail}
                </p>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Active Scan Results — Asymmetric Posture Layout */}
      {result && (
        <div className="space-y-4 pl-fade-rise">
          {/* Telemetry Ribbon */}
          <section className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-4 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4 flex items-center justify-between gap-4">
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                  Policy Gate ({result.policy.fail_on})
                </div>
                <div
                  className={`mt-1 text-2xl font-bold tracking-tight ${
                    result.policy.status === "PASS"
                      ? "text-emerald-400"
                      : "text-rose-400"
                  }`}
                >
                  {result.policy.status}
                </div>
                <div className="text-[11px] text-zinc-500 mt-0.5 line-clamp-1">
                  {result.policy.reasons[0] ?? "Release thresholds satisfied"}
                </div>
              </div>
              <div className="text-right">
                <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                  Risk Score
                </div>
                <div
                  className={`mt-1 text-2xl font-mono font-bold tabular-nums ${
                    result.policy.risk_score >= 60
                      ? "text-rose-400"
                      : result.policy.risk_score >= 25
                      ? "text-amber-300"
                      : "text-emerald-400"
                  }`}
                >
                  {result.policy.risk_score}
                  <span className="text-xs text-zinc-600">/100</span>
                </div>
                <div className="mt-1.5 h-1.5 w-24 rounded-full bg-zinc-800 overflow-hidden ml-auto">
                  <div
                    className={`h-full transition-all ${
                      result.policy.risk_score >= 60
                        ? "bg-rose-500"
                        : result.policy.risk_score >= 25
                        ? "bg-amber-400"
                        : "bg-emerald-400"
                    }`}
                    style={{ width: `${result.policy.risk_score}%` }}
                  />
                </div>
              </div>
            </div>

            <div className="md:col-span-5 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4 grid grid-cols-4 gap-2 text-center">
              {(["critical", "high", "medium", "low"] as const).map((sev) => (
                <button
                  key={sev}
                  onClick={() =>
                    setSeverityFilter((cur) => (cur === sev ? "all" : sev))
                  }
                  className={[
                    "rounded-lg border py-2 transition-colors",
                    severityFilter === sev
                      ? "border-red-500/70 bg-red-500/10"
                      : "border-zinc-800/90 bg-zinc-900/50 hover:border-zinc-700",
                  ].join(" ")}
                >
                  <div className="text-[10px] font-mono uppercase text-zinc-500">
                    {sev}
                  </div>
                  <div className="text-xl font-mono font-semibold text-zinc-100 tabular-nums">
                    {result.policy.counts[sev] ?? 0}
                  </div>
                </button>
              ))}
            </div>

            <div className="md:col-span-3 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4 flex flex-col justify-between gap-2">
              <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                Noise Triage &amp; Baseline
              </div>
              <div className="text-xs font-mono text-zinc-300">
                Show {result.triage_summary.show} · Review{" "}
                {result.triage_summary.review} · Hide{" "}
                {result.triage_summary.hide}
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() =>
                    setBaselineByMode((prev) => ({
                      ...prev,
                      [mode]: result.findings.map((f) => f.fingerprint),
                    }))
                  }
                  className="px-2.5 py-1 rounded border border-red-500/50 bg-red-500/10 hover:bg-red-500/20 text-[11px] font-mono text-red-200"
                >
                  Save Baseline
                </button>
                {baseline.length > 0 && (
                  <button
                    onClick={() => {
                      setBaselineByMode((prev) => ({ ...prev, [mode]: [] }));
                      setNewOnly(false);
                    }}
                    className="px-2 py-1 rounded border border-zinc-800 text-[11px] font-mono text-zinc-400 hover:text-zinc-200"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          </section>

          {/* Asymmetric Master-Detail Workspace (7 / 5 split) */}
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            <div className="lg:col-span-7 rounded-xl border border-zinc-800 bg-zinc-950/75 overflow-hidden">
              <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-zinc-800 bg-zinc-900/50">
                <span className="text-xs font-semibold uppercase tracking-widest text-zinc-200">
                  {activeMeta.name} Findings ({filteredFindings.length})
                </span>

                <div className="flex items-center gap-1 text-[10px] font-mono uppercase">
                  {(
                    [
                      ["all", "All"],
                      ["show", "Actionable"],
                      ["review", "Review+"],
                    ] as const
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      onClick={() => setTriageFilter(k)}
                      className={[
                        "px-2 py-0.5 rounded border",
                        triageFilter === k
                          ? "border-red-500/60 bg-red-500/15 text-red-200"
                          : "border-zinc-800 text-zinc-500 hover:text-zinc-300",
                      ].join(" ")}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>

                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter findings..."
                  className="ml-auto rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs font-mono text-zinc-200 focus:border-red-500/60 focus:outline-none w-44"
                />
              </div>

              {filteredFindings.length === 0 ? (
                <div className="p-6 text-xs font-mono text-emerald-400">
                  No findings match the current filter criteria.
                </div>
              ) : (
                <div className="divide-y divide-zinc-800/80 max-h-[540px] overflow-auto">
                  {filteredFindings.map((f) => {
                    const expanded = expandedFp === f.fingerprint;
                    const status = triageStates[f.fingerprint] ?? "open";
                    return (
                      <div
                        key={f.fingerprint}
                        className="p-3.5 hover:bg-zinc-900/35 transition-colors"
                      >
                        <div className="flex items-start gap-2.5">
                          <span
                            className={`mt-1.5 h-2 w-2 rounded-full flex-shrink-0 ${SEVERITY_BAR[f.severity]}`}
                          />
                          <button
                            onClick={() =>
                              setExpandedFp(expanded ? null : f.fingerprint)
                            }
                            className="flex-1 text-left space-y-1"
                          >
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span
                                className={`px-1.5 py-0.5 rounded border text-[10px] font-mono uppercase font-semibold ${SEVERITY_BADGE[f.severity]}`}
                              >
                                {f.severity}
                              </span>
                              <span className="px-1.5 py-0.5 rounded border border-zinc-800 bg-zinc-900 text-[10px] font-mono uppercase text-zinc-400">
                                {f.triage}
                              </span>
                              {f.cwe && (
                                <span className="text-[10px] font-mono text-zinc-500">
                                  {f.cwe}
                                </span>
                              )}
                              <span className="text-xs md:text-sm font-semibold text-zinc-100">
                                {f.title}
                              </span>
                            </div>
                            <div className="text-[11px] font-mono text-zinc-500">
                              {f.file ?? result.target}
                              {f.line ? `:${f.line}` : ""}
                              {f.fixed_version
                                ? ` · upgrade → ${f.fixed_version}`
                                : ""}
                            </div>
                          </button>

                          <select
                            aria-label="Finding triage status"
                            value={status}
                            onChange={(e) =>
                              setTriageStates((prev) => ({
                                ...prev,
                                [f.fingerprint]: e.target.value as FindingStatus,
                              }))
                            }
                            className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-[10px] font-mono text-zinc-300"
                          >
                            <option value="open">Open</option>
                            <option value="accepted">Accepted Risk</option>
                            <option value="suppressed">Suppressed</option>
                            <option value="fixed">Fixed</option>
                          </select>
                        </div>

                        {expanded && (
                          <div className="mt-3 pl-4.5 space-y-2 text-xs">
                            <p className="text-zinc-300 leading-relaxed">
                              {f.description}
                            </p>
                            {f.snippet && (
                              <pre className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-[11px] text-rose-300 overflow-x-auto">
                                {f.snippet}
                              </pre>
                            )}
                            <div className="rounded border border-emerald-900/40 bg-emerald-950/20 px-2.5 py-1.5 text-emerald-300/90">
                              <span className="font-semibold">Remediation:</span>{" "}
                              {f.remediation}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="lg:col-span-5 space-y-4">
              <div className="rounded-xl border border-zinc-800 bg-zinc-950/75 p-4 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold uppercase tracking-widest text-zinc-300">
                    Scan Trace
                  </span>
                  <span className="font-mono text-[11px] text-zinc-500">
                    {result.target}
                  </span>
                </div>
                <div className="space-y-1 font-mono text-[11px] text-zinc-400">
                  {result.steps.map((s, idx) => (
                    <div key={idx} className="flex items-start gap-2">
                      <span className="text-emerald-400">✓</span>
                      <span>{s}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-zinc-800 bg-zinc-950/75 overflow-hidden">
                <div className="flex flex-wrap items-center gap-1.5 px-3 py-2.5 border-b border-zinc-800 bg-zinc-900/50 text-[10px] font-mono uppercase">
                  {(
                    [
                      ["sarif", "SARIF 2.1.0"],
                      ["cyclonedx", "CycloneDX"],
                      ["openvex", "OpenVEX"],
                      ["fix_brief", "Fix Brief"],
                    ] as const
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      onClick={() => setEvidenceTab(k)}
                      className={[
                        "px-2 py-1 rounded border transition-colors",
                        evidenceTab === k
                          ? "border-red-500/60 bg-red-500/15 text-red-200"
                          : "border-zinc-800 text-zinc-500 hover:text-zinc-300",
                      ].join(" ")}
                    >
                      {lbl}
                    </button>
                  ))}

                  <div className="ml-auto flex gap-1.5">
                    <button
                      onClick={copyEvidence}
                      className="px-2 py-1 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-300 normal-case"
                    >
                      {copied ? "Copied" : "Copy"}
                    </button>
                    <button
                      onClick={downloadEvidence}
                      className="px-2 py-1 rounded border border-emerald-800 hover:border-emerald-600 text-emerald-300 normal-case"
                    >
                      Download
                    </button>
                  </div>
                </div>

                <pre className="max-h-[360px] overflow-auto p-3 font-mono text-[11px] leading-relaxed text-zinc-300 whitespace-pre-wrap">
                  {evidencePreview}
                </pre>
              </div>
            </div>
          </section>
        </div>
      )}

      {/* Below-the-fold guide for the active module + release evidence */}
      <section className="pt-4 mx-auto w-full max-w-5xl border-t border-zinc-900">
        <RevealSection title={`${activeMeta.name} · Release Pipeline`}>
          <p>
            Every <span className="text-red-400 font-semibold">{activeMeta.name}</span>{" "}
            run feeds directly into Red-Shield&apos;s release gate: findings are
            scored (`0–100`), deduplicated against your saved baseline
            fingerprints, and exported as{" "}
            <span className="text-zinc-200 font-mono">SARIF 2.1.0</span>,{" "}
            <span className="text-zinc-200 font-mono">CycloneDX 1.5</span>,{" "}
            <span className="text-zinc-200 font-mono">OpenVEX</span>, and
            Markdown remediation briefs.
          </p>
        </RevealSection>
      </section>
    </div>
  );
}

function PresetBtn({
  label,
  onClick,
}: {
  label: string;
  onClick: () => void;
}) {
  return (
    <button
      onClick={onClick}
      className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900/60 hover:border-red-500/50 text-zinc-400 hover:text-red-200 transition-colors"
    >
      {label}
    </button>
  );
}

function SelectGroup({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  return (
    <label className="inline-flex items-center gap-1.5 rounded border border-zinc-800 bg-zinc-950/70 px-2 py-1 text-[11px] text-zinc-400">
      <span className="uppercase tracking-wider text-zinc-500">{label}</span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="bg-transparent text-zinc-200 font-mono focus:outline-none"
      >
        {options.map((opt) => (
          <option key={opt} value={opt} className="bg-zinc-950">
            {opt}
          </option>
        ))}
      </select>
    </label>
  );
}
