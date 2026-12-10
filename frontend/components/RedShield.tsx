"use client";

import { useMemo, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";
import { PanelShell } from "./PanelShell";

type ShieldMode = "code" | "dependencies" | "url" | "github";
type Depth = "basic" | "major" | "deep";
type Focus = "all" | "breach" | "bug";
type FailOn = "critical" | "high" | "medium" | "none";
type TriageFilter = "show" | "review" | "all";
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

const MODES: {
  id: ShieldMode;
  name: string;
  badge: string;
  description: string;
}[] = [
  {
    id: "code",
    name: "Code Audit",
    badge: "{ }",
    description:
      "Static scan for secrets, SQLi, deserialization, eval, path traversal, and TLS bugs.",
  },
  {
    id: "dependencies",
    name: "Dependencies",
    badge: "OSV",
    description:
      "Match npm/PyPI manifests against OSV.dev CVEs with noise triage & fix versions.",
  },
  {
    id: "url",
    name: "Live Probe",
    badge: "HTTP",
    description:
      "Probe security headers, CORS reflection, exposed files, and error leaks.",
  },
  {
    id: "github",
    name: "GitHub Audit",
    badge: "GIT",
    description:
      "Audit repo security posture, secret scanning, and GitHub Actions workflows.",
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

export function RedShield() {
  const [mode, setMode] = useState<ShieldMode>("code");
  const [inputs, setInputs] = useState<Record<ShieldMode, { input: string; filename: string }>>(DEFAULT_INPUTS);
  const [depth, setDepth] = useState<Depth>("deep");
  const [focus, setFocus] = useState<Focus>("all");
  const [failOn, setFailOn] = useState<FailOn>("high");
  const [triageFilter, setTriageFilter] = useState<TriageFilter>("all");
  const [evidenceTab, setEvidenceTab] = useState<EvidenceTab>("sarif");
  const [baseline, setBaseline] = useState<string[]>([]);
  const [newOnly, setNewOnly] = useState(false);
  const [triageStates, setTriageStates] = useState<Record<string, FindingStatus>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ShieldResponse | null>(null);

  const current = inputs[mode];

  const updateCurrent = (patch: Partial<{ input: string; filename: string }>) => {
    setInputs((prev) => ({
      ...prev,
      [mode]: { ...prev[mode], ...patch },
    }));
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
        setResult(data as ShieldResponse);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error");
    } finally {
      setLoading(false);
    }
  };

  const visibleFindings = useMemo(() => {
    if (!result) return [];
    if (triageFilter === "show") {
      return result.findings.filter((f) => f.triage === "show");
    }
    if (triageFilter === "review") {
      return result.findings.filter((f) => f.triage === "show" || f.triage === "review");
    }
    return result.findings;
  }, [result, triageFilter]);

  const evidencePreview = useMemo(() => {
    if (!result) return "";
    if (evidenceTab === "fix_brief") return result.evidence.fix_brief;
    return JSON.stringify(result.evidence[evidenceTab], null, 2);
  }, [result, evidenceTab]);

  const downloadEvidence = () => {
    if (!result) return;
    const fileMap: Record<EvidenceTab, { name: string; mime: string }> = {
      sarif: { name: "redloop-shield.sarif.json", mime: "application/json" },
      cyclonedx: { name: "redloop-sbom.cdx.json", mime: "application/json" },
      openvex: { name: "redloop-vex.json", mime: "application/json" },
      fix_brief: { name: "redloop-fixes.md", mime: "text/markdown" },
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

  const saveBaseline = () => {
    if (!result) return;
    setBaseline(result.findings.map((f) => f.fingerprint));
  };

  return (
    <section className="w-full h-full flex flex-col">
      {/* Mode selector — matches TechniquePicker tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2 w-full flex-shrink-0 mb-3">
        {MODES.map((m) => {
          const active = mode === m.id;
          return (
            <button
              key={m.id}
              onClick={() => {
                setMode(m.id);
                setError(null);
              }}
              disabled={loading}
              className={[
                "group relative rounded-lg border px-3 py-2 text-left transition-all",
                active
                  ? "border-red-500/80 bg-red-500/[0.08] shadow-[0_0_0_1px_rgba(239,68,68,0.35),0_0_24px_-6px_rgba(239,68,68,0.45)]"
                  : "border-zinc-800 bg-zinc-950/60 hover:border-zinc-600 hover:bg-zinc-900/60",
                loading && "opacity-60 cursor-not-allowed",
              ]
                .filter(Boolean)
                .join(" ")}
            >
              <div className="flex items-center justify-between gap-2 whitespace-nowrap">
                <span
                  className={[
                    "text-xs md:text-sm font-semibold tracking-tight",
                    active ? "text-red-100" : "text-zinc-100",
                  ].join(" ")}
                >
                  {m.name}
                </span>
                <span
                  className={[
                    "font-mono text-[10px] px-1.5 py-0.5 rounded",
                    active
                      ? "text-red-300 bg-red-500/10"
                      : "text-zinc-500 bg-zinc-900 group-hover:text-zinc-300",
                  ].join(" ")}
                >
                  {m.badge}
                </span>
              </div>
              <p className="mt-1 text-[11px] text-zinc-500 line-clamp-1">
                {m.description}
              </p>
            </button>
          );
        })}
      </div>

      {/* Controls strip */}
      <div className="flex flex-wrap items-center gap-2 mb-3 flex-shrink-0 text-xs">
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
              "px-2.5 py-1 rounded border text-[11px] font-mono transition-colors",
              newOnly
                ? "border-red-500/70 bg-red-500/10 text-red-200"
                : "border-zinc-800 bg-zinc-950/60 text-zinc-400 hover:text-zinc-200",
            ].join(" ")}
          >
            new-only ({baseline.length} baselined)
          </button>
        )}

        <div className="ml-auto">
          <button
            onClick={runScan}
            disabled={loading || !current.input.trim()}
            className="px-6 py-2 rounded-full text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_28px_-8px_rgba(239,68,68,0.85)] disabled:opacity-50 disabled:cursor-not-allowed transition-all"
          >
            {loading ? "Scanning..." : "Run Shield Scan →"}
          </button>
        </div>
      </div>

      {/* 4-panel Red-Shield workbench */}
      <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-2 md:grid-rows-2 gap-3">
        {/* 01 · Target Input */}
        <PanelShell step="01" title="Target Input" tone="rose" active={loading}>
          <div className="flex flex-col h-full gap-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              {(mode === "code" || mode === "dependencies") && (
                <input
                  value={current.filename}
                  onChange={(e) => updateCurrent({ filename: e.target.value })}
                  placeholder={mode === "code" ? "app.py" : "package.json"}
                  className="rounded border border-zinc-800 bg-zinc-900/70 px-2 py-1 text-xs text-zinc-200 focus:border-red-500/60 focus:outline-none w-40"
                />
              )}
              <div className="flex flex-wrap gap-1.5 ml-auto">
                {mode === "code" && (
                  <button
                    onClick={() =>
                      updateCurrent({ input: CODE_SAMPLE, filename: "app.py" })
                    }
                    className="px-2 py-0.5 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 hover:text-zinc-200"
                  >
                    Load Vulnerable Sample
                  </button>
                )}
                {mode === "dependencies" && (
                  <>
                    <button
                      onClick={() =>
                        updateCurrent({
                          input: PKG_SAMPLE,
                          filename: "package.json",
                        })
                      }
                      className="px-2 py-0.5 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 hover:text-zinc-200"
                    >
                      npm sample
                    </button>
                    <button
                      onClick={() =>
                        updateCurrent({
                          input: REQ_SAMPLE,
                          filename: "requirements.txt",
                        })
                      }
                      className="px-2 py-0.5 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 hover:text-zinc-200"
                    >
                      PyPI sample
                    </button>
                  </>
                )}
                {mode === "url" && (
                  <button
                    onClick={() => updateCurrent({ input: "sandbox" })}
                    className="px-2 py-0.5 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 hover:text-zinc-200"
                  >
                    Use Internal Sandbox (/t)
                  </button>
                )}
                {mode === "github" && (
                  <>
                    <button
                      onClick={() =>
                        updateCurrent({ input: "pallets/flask" })
                      }
                      className="px-2 py-0.5 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 hover:text-zinc-200"
                    >
                      pallets/flask
                    </button>
                    <button
                      onClick={() =>
                        updateCurrent({ input: "DHANANJAY-2006/RedLoop" })
                      }
                      className="px-2 py-0.5 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 hover:text-zinc-200"
                    >
                      RedLoop
                    </button>
                  </>
                )}
              </div>
            </div>

            {mode === "code" || mode === "dependencies" ? (
              <textarea
                value={current.input}
                onChange={(e) => updateCurrent({ input: e.target.value })}
                spellCheck={false}
                className="flex-1 min-h-[120px] w-full resize-none rounded border border-zinc-800 bg-zinc-900/70 p-2.5 text-xs text-zinc-200 focus:border-red-500/60 focus:outline-none"
                placeholder={
                  mode === "code"
                    ? "Paste source code to audit..."
                    : "Paste package.json or requirements.txt..."
                }
              />
            ) : (
              <input
                value={current.input}
                onChange={(e) => updateCurrent({ input: e.target.value })}
                className="w-full rounded border border-zinc-800 bg-zinc-900/70 px-3 py-2 text-xs text-zinc-200 focus:border-red-500/60 focus:outline-none"
                placeholder={
                  mode === "url"
                    ? "https://example.com or 'sandbox'"
                    : "owner/repo or https://github.com/owner/repo"
                }
              />
            )}

            {result && result.steps.length > 0 && (
              <div className="rounded border border-zinc-800/80 bg-zinc-900/40 px-2.5 py-1.5 text-[11px] text-zinc-400 space-y-0.5">
                {result.steps.map((s, idx) => (
                  <div key={idx} className="truncate">
                    <span className="text-red-400 mr-1.5">›</span>
                    {s}
                  </div>
                ))}
              </div>
            )}
          </div>
        </PanelShell>

        {/* 02 · Findings & Triage */}
        <PanelShell
          step="02"
          title="Findings & Triage"
          tone="amber"
          active={loading}
        >
          <div className="flex flex-col h-full gap-2">
            <div className="flex items-center justify-between gap-2 text-[10px] uppercase tracking-wider">
              <div className="flex gap-1">
                {(
                  [
                    ["show", "Actionable"],
                    ["review", "Review+"],
                    ["all", "All"],
                  ] as const
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    onClick={() => setTriageFilter(k)}
                    className={[
                      "px-2 py-0.5 rounded border transition-colors",
                      triageFilter === k
                        ? "border-amber-400/60 bg-amber-400/10 text-amber-200"
                        : "border-zinc-800 text-zinc-500 hover:text-zinc-300",
                    ].join(" ")}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
              {result && (
                <span className="text-zinc-500">
                  {visibleFindings.length} / {result.all_findings_count} shown
                </span>
              )}
            </div>

            {!result ? (
              <p className="text-zinc-600 text-xs">
                Run a scan to inspect classified findings, CVEs, and noise
                triage.
              </p>
            ) : visibleFindings.length === 0 ? (
              <p className="text-emerald-400/80 text-xs">
                No findings match the current filter.
              </p>
            ) : (
              <div className="space-y-2 overflow-auto pr-1">
                {visibleFindings.map((f) => {
                  const status = triageStates[f.fingerprint] ?? "open";
                  return (
                    <div
                      key={f.fingerprint}
                      className="rounded border border-zinc-800 bg-zinc-900/70 p-2.5 text-xs space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`px-1.5 py-0.5 rounded border text-[10px] uppercase font-semibold ${SEVERITY_BADGE[f.severity]}`}
                        >
                          {f.severity}
                        </span>
                        <span className="px-1.5 py-0.5 rounded border border-zinc-800 bg-zinc-950 text-[10px] uppercase text-zinc-400">
                          {f.triage}
                        </span>
                        {f.cwe && (
                          <span className="text-[10px] text-zinc-500">
                            {f.cwe}
                          </span>
                        )}
                        <span className="font-semibold text-zinc-100">
                          {f.title}
                        </span>
                        <select
                          aria-label="Finding triage status"
                          value={status}
                          onChange={(e) =>
                            setTriageStates((prev) => ({
                              ...prev,
                              [f.fingerprint]: e.target.value as FindingStatus,
                            }))
                          }
                          className="ml-auto rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 text-[10px] text-zinc-300"
                        >
                          <option value="open">Open</option>
                          <option value="accepted">Accepted Risk</option>
                          <option value="suppressed">Suppressed</option>
                          <option value="fixed">Fixed</option>
                        </select>
                      </div>

                      {(f.file || f.line) && (
                        <div className="text-[11px] text-zinc-500">
                          {f.file}
                          {f.line ? `:${f.line}` : ""}
                          {f.fixed_version ? ` · fix → ${f.fixed_version}` : ""}
                        </div>
                      )}

                      <p className="text-zinc-400 leading-snug">
                        {f.description}
                      </p>

                      {f.snippet && (
                        <pre className="rounded bg-zinc-950/80 border border-zinc-800/80 px-2 py-1 text-[11px] text-rose-300 overflow-x-auto">
                          {f.snippet}
                        </pre>
                      )}

                      <div className="text-[11px] text-emerald-400/90">
                        Fix: {f.remediation}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </PanelShell>

        {/* 03 · Policy Gate & Risk */}
        <PanelShell
          step="03"
          title="Policy Gate & Risk"
          tone="sky"
          active={loading}
        >
          {!result ? (
            <p className="text-zinc-600 text-xs">
              Release gate (PASS/FAIL), supply-chain risk score (0–100), and
              baseline controls appear here.
            </p>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2.5">
                <div className="rounded border border-zinc-800 bg-zinc-900/60 p-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                    Policy Gate ({result.policy.fail_on})
                  </div>
                  <div
                    className={`mt-1 text-2xl font-semibold ${
                      result.policy.status === "PASS"
                        ? "text-emerald-400"
                        : "text-rose-400"
                    }`}
                  >
                    {result.policy.status}
                  </div>
                  <div className="text-[11px] text-zinc-500">
                    {result.policy.reasons[0] ?? "All release rules satisfied"}
                  </div>
                </div>

                <div className="rounded border border-zinc-800 bg-zinc-900/60 p-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                    Risk Score
                  </div>
                  <div
                    className={`mt-1 text-2xl font-semibold tabular-nums ${
                      result.policy.risk_score >= 60
                        ? "text-rose-400"
                        : result.policy.risk_score >= 25
                        ? "text-amber-300"
                        : "text-emerald-400"
                    }`}
                  >
                    {result.policy.risk_score} / 100
                  </div>
                  <div className="text-[11px] text-zinc-500">
                    Show: {result.triage_summary.show} · Review:{" "}
                    {result.triage_summary.review} · Hide:{" "}
                    {result.triage_summary.hide}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-4 gap-2 text-center">
                {(["critical", "high", "medium", "low"] as const).map((sev) => (
                  <div
                    key={sev}
                    className="rounded border border-zinc-800 bg-zinc-900/50 py-2"
                  >
                    <div className="text-[10px] uppercase text-zinc-500">
                      {sev}
                    </div>
                    <div className="text-lg font-semibold text-zinc-200 tabular-nums">
                      {result.policy.counts[sev] ?? 0}
                    </div>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  onClick={saveBaseline}
                  className="px-2.5 py-1 rounded border border-sky-800 hover:border-sky-600 text-sky-300 text-[11px]"
                >
                  Save as Baseline ({result.findings.length})
                </button>
                {baseline.length > 0 && (
                  <button
                    onClick={() => {
                      setBaseline([]);
                      setNewOnly(false);
                    }}
                    className="px-2.5 py-1 rounded border border-zinc-800 hover:border-zinc-600 text-zinc-400 text-[11px]"
                  >
                    Clear Baseline
                  </button>
                )}
              </div>
            </div>
          )}
        </PanelShell>

        {/* 04 · Release Evidence */}
        <PanelShell
          step="04"
          title="Release Evidence"
          tone="emerald"
          active={loading}
        >
          {!result ? (
            <p className="text-zinc-600 text-xs">
              SARIF 2.1.0, CycloneDX 1.5 SBOM, OpenVEX, and Markdown Fix Briefs
              are generated here.
            </p>
          ) : (
            <div className="flex flex-col h-full gap-2">
              <div className="flex flex-wrap items-center gap-1.5 text-[10px] uppercase tracking-wider">
                {(
                  [
                    ["sarif", "SARIF"],
                    ["cyclonedx", "SBOM"],
                    ["openvex", "OpenVEX"],
                    ["fix_brief", "Fix Brief"],
                  ] as const
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    onClick={() => setEvidenceTab(k)}
                    className={[
                      "px-2 py-0.5 rounded border transition-colors",
                      evidenceTab === k
                        ? "border-emerald-500/60 bg-emerald-500/10 text-emerald-300"
                        : "border-zinc-800 text-zinc-500 hover:text-zinc-300",
                    ].join(" ")}
                  >
                    {lbl}
                  </button>
                ))}
                <button
                  onClick={downloadEvidence}
                  className="ml-auto px-2 py-0.5 rounded border border-emerald-800 hover:border-emerald-600 text-emerald-300 normal-case tracking-normal"
                >
                  Download
                </button>
              </div>

              <pre className="flex-1 overflow-auto rounded border border-zinc-800 bg-zinc-950/70 p-2.5 text-[11px] leading-relaxed text-zinc-300 whitespace-pre-wrap">
                {evidencePreview}
              </pre>
            </div>
          )}
        </PanelShell>
      </div>

      {error && (
        <div className="mt-2 rounded border border-rose-900 bg-rose-950/40 px-3 py-1.5 text-xs text-rose-300 flex-shrink-0">
          {error}
        </div>
      )}
    </section>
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
    <label className="inline-flex items-center gap-1.5 rounded border border-zinc-800 bg-zinc-950/60 px-2 py-1 text-[11px] text-zinc-400">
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
