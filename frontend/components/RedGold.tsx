"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";
import { getFindingsContext, updateFindingsContext, useFindingsContext } from "@/lib/findingsStore";

type GoldLens =
  | "graph"
  | "syntrix"
  | "ghosttrace"
  | "findings"
  | "trace"
  | "exports";

type GoldInputMode = "url" | "trace";
type GoldFindingStatus = "Observed" | "Verified" | "Rejected";

type GoldFinding = {
  id: string;
  source: string;
  title: string;
  severity: string;
  status: GoldFindingStatus;
  category: string;
  resource: string;
  description: string;
  evidenceIds: string[];
  checkId?: string;
};

type GoldResponse = {
  target: string;
  inputMode: GoldInputMode;
  sanitization: {
    eventCount: number;
    secrets: number;
    tokens: number;
    emails: number;
    totalRedacted: number;
  };
  events: {
    id: string;
    ts: string;
    role: string;
    actor: string;
    method: string;
    path: string;
    resource: string;
    status: number;
    allowed: boolean;
    step: string;
    note: string;
    bodyPreview: string;
  }[];
  syntrix: {
    workflows: {
      actor: string;
      role: string;
      steps: string[];
      eventIds: string[];
    }[];
    transitions: {
      from: string;
      to: string;
      count: number;
      evidenceIds: string[];
    }[];
    candidateRules: {
      id: string;
      rule: string;
      evidenceIds: string[];
      confidence: string;
    }[];
  };
  ghosttrace: {
    roles: string[];
    resources: string[];
    matrix: Record<
      string,
      Record<
        string,
        {
          verdict: "ALLOWED" | "DENIED" | "MIXED" | "UNOBSERVED";
          count: number;
          statuses: number[];
          evidenceIds: string[];
        }
      >
    >;
  };
  graph: {
    nodes: { id: string; label: string; kind: "role" | "workflow" | "resource" | "finding" }[];
    edges: { from: string; to: string; label: string }[];
  };
  findings: GoldFinding[];
  aiSummary?: string | null;
  scorecard: {
    score: number;
    passedCount: number;
    flaggedCount: number;
    totalChecks: number;
    checks: { id: string; category: string; label: string; status: "PASS" | "FLAGGED" | "UNOBSERVED" }[];
  };
  exports: {
    markdown: string;
    csv: string;
    html: string;
  };
};

const VERDICT_STYLE: Record<string, string> = {
  ALLOWED: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  DENIED: "border-zinc-700 bg-zinc-900/80 text-zinc-400",
  MIXED: "border-amber-500/50 bg-amber-500/10 text-amber-300",
  UNOBSERVED: "border-zinc-800/70 bg-zinc-950/40 text-zinc-600",
};

const CHECK_STATUS_STYLE: Record<string, string> = {
  PASS: "text-emerald-400",
  FLAGGED: "text-rose-400",
  UNOBSERVED: "text-zinc-500",
};

export function RedGold({
  initialMode = "url",
  initialTarget = "",
}: {
  initialMode?: GoldInputMode;
  initialTarget?: string;
} = {}) {
  const traceFileRef = useRef<HTMLInputElement>(null);
  const extFileRef = useRef<HTMLInputElement>(null);

  const [initialTraceSnapshot] = useState(() => getFindingsContext().pendingTrafficTrace ?? "");
  const [inputMode, setInputMode] = useState<GoldInputMode>(() =>
    initialTraceSnapshot.trim() ? "trace" : initialMode,
  );
  const [targetName, setTargetName] = useState(() =>
    initialTraceSnapshot.trim() ? "Live Browser Session" : "",
  );
  const [targetUrl, setTargetUrl] = useState(initialMode === "url" ? initialTarget : "");
  const [rawTrace, setRawTrace] = useState(() => initialTraceSnapshot);
  const [traceFilename, setTraceFilename] = useState<string | null>(() =>
    initialTraceSnapshot.trim() ? "live-browser-capture.jsonl" : null,
  );
  const [extImport, setExtImport] = useState("");
  const [extFilename, setExtFilename] = useState<string | null>(null);
  const [showImport, setShowImport] = useState(false);
  const [intakeOpen, setIntakeOpen] = useState(true);
  const [lens, setLens] = useState<GoldLens>("graph");
  const [result, setResult] = useState<GoldResponse | null>(null);
  const [findingStatuses, setFindingStatuses] = useState<Record<string, GoldFindingStatus>>({});
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [exportFormat, setExportFormat] = useState<"markdown" | "html" | "csv" | "json">("markdown");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { pendingTrafficTrace } = useFindingsContext();

  const executeAnalysis = useCallback(
    async (params: {
      mode: GoldInputMode;
      url: string;
      trace: string;
      name: string;
      ext: string;
    }) => {
      const valid =
        params.mode === "url" ? Boolean(params.url.trim()) : Boolean(params.trace.trim());
      if (!valid) return;
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`${API_BASE}/api/gold/analyze`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target_name: params.name,
            input_mode: params.mode,
            raw_trace: params.mode === "trace" ? params.trace : "",
            target_url: params.mode === "url" ? params.url : "",
            external_findings_raw: params.ext.trim() ? params.ext : null,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          setError(data?.detail ?? `Analysis failed (${res.status})`);
          return;
        }
        const parsed = data as GoldResponse;
        setResult(parsed);
        setIntakeOpen(false);
        setSelectedNodeId(null);
        updateFindingsContext({
          traffic: {
            target: parsed.target,
            inputMode: parsed.inputMode,
            scorecard: {
              score: parsed.scorecard.score,
              passedCount: parsed.scorecard.passedCount,
              flaggedCount: parsed.scorecard.flaggedCount,
            },
            findings: parsed.findings.slice(0, 12).map((f) => ({
              severity: f.severity,
              title: f.title,
              description: f.description,
            })),
            updatedAt: Date.now(),
          },
        });
      } catch (err) {
        setError(err instanceof Error ? err.message : "Network error");
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (!pendingTrafficTrace || !pendingTrafficTrace.trim()) return;
    const traceCopy = pendingTrafficTrace;
    queueMicrotask(() => {
      setInputMode("trace");
      setRawTrace(traceCopy);
      setTraceFilename("live-browser-capture.jsonl");
      setTargetName("Live Browser Session");
      setIntakeOpen(false);
      updateFindingsContext({ pendingTrafficTrace: null });
      void executeAnalysis({
        mode: "trace",
        url: "",
        trace: traceCopy,
        name: "Live Browser Session",
        ext: "",
      });
    });
  }, [pendingTrafficTrace, executeAnalysis]);

  const canRun =
    inputMode === "url" ? Boolean(targetUrl.trim()) : Boolean(rawTrace.trim());

  const runAnalysis = () =>
    executeAnalysis({
      mode: inputMode,
      url: targetUrl,
      trace: rawTrace,
      name: targetName,
      ext: extImport,
    });

  const handleTraceFile = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    setTraceFilename(file.name);
    if (!targetName.trim()) setTargetName(file.name);
    setRawTrace(text);
    setInputMode("trace");
  };

  const handleExternalFile = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    setExtFilename(file.name);
    setExtImport(text);
    setShowImport(true);
  };

  const graphLayout = useMemo(() => {
    if (!result) return { positioned: [], edges: [] };
    const cols: Record<string, number> = {
      role: 100,
      workflow: 320,
      resource: 570,
      finding: 820,
    };
    const grouped: Record<string, typeof result.graph.nodes> = {
      role: [],
      workflow: [],
      resource: [],
      finding: [],
    };
    for (const n of result.graph.nodes) {
      grouped[n.kind]?.push(n);
    }
    const posMap = new Map<string, { x: number; y: number; node: (typeof result.graph.nodes)[number] }>();
    for (const [kind, list] of Object.entries(grouped)) {
      const spacing = Math.min(54, 340 / Math.max(1, list.length));
      list.forEach((node, idx) => {
        posMap.set(node.id, {
          x: cols[kind],
          y: 48 + idx * spacing,
          node,
        });
      });
    }
    return {
      positioned: Array.from(posMap.values()),
      edges: result.graph.edges
        .map((e) => ({
          ...e,
          src: posMap.get(e.from),
          dst: posMap.get(e.to),
        }))
        .filter((e) => e.src && e.dst),
    };
  }, [result]);

  const exportPreview = useMemo(() => {
    if (!result) return "";
    if (exportFormat === "json") return JSON.stringify(result, null, 2);
    return result.exports[exportFormat];
  }, [result, exportFormat]);

  const downloadExport = () => {
    if (!result) return;
    const map = {
      markdown: { name: "redgold-report.md", mime: "text/markdown" },
      html: { name: "redgold-report.html", mime: "text/html" },
      csv: { name: "redgold-findings.csv", mime: "text/csv" },
      json: { name: "redgold-session.json", mime: "application/json" },
    }[exportFormat];
    const blob = new Blob([exportPreview], { type: map.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = map.name;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="w-full min-w-0 space-y-6 pb-12">
      {/* Header Banner */}
      <section className="pl-fade-rise border-b border-zinc-800/70 pb-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="space-y-1.5 max-w-2xl">
          <div className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.2em] text-amber-300">
            <span className="h-1.5 w-1.5 rounded-full bg-amber-400 animate-pulse" />
            <span>Traffic Analyzer · Behavioral &amp; Trust-Boundary Modeling</span>
          </div>
          <h1 className="text-2xl md:text-3xl font-semibold text-white tracking-tight">
            Workflow reconstruction, Role × Resource permissions &amp; live boundary modeling.
          </h1>
          <p className="text-xs md:text-sm text-zinc-400 leading-relaxed">
            Passively crawls real public web applications or ingests exported HAR 1.2 / Nginx access logs,
            strips sensitive tokens and emails prior to modeling, maps Role × Resource permissions into one
            Unified Intelligence Graph, and exports JSON/Markdown/HTML/CSV audit reports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {result && (
            <button
              onClick={() => setIntakeOpen((o) => !o)}
              className="px-3.5 py-1.5 rounded-full border border-zinc-700 text-xs font-mono text-zinc-300 hover:border-amber-400/60"
            >
              {intakeOpen ? "Hide Target Intake" : "New URL / Trace"}
            </button>
          )}
          <button
            onClick={runAnalysis}
            disabled={loading || !canRun}
            className="px-5 py-2 rounded-full text-xs md:text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_28px_-6px_rgba(239,68,68,0.85)] disabled:opacity-50"
          >
            {loading ? "Modeling..." : "Run Traffic Analysis →"}
          </button>
        </div>
      </section>

      {/* Real URL Crawler or HAR / Log Observer Intake */}
      {intakeOpen && (
        <section className="rounded-xl border border-zinc-800/90 bg-zinc-950/75 p-4 md:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-900/60 p-1 font-mono text-xs">
              <button
                type="button"
                onClick={() => setInputMode("url")}
                className={[
                  "px-3 py-1.5 rounded-md transition-colors",
                  inputMode === "url"
                    ? "bg-amber-400/15 text-amber-200 border border-amber-400/50"
                    : "text-zinc-400 hover:text-zinc-200",
                ].join(" ")}
              >
                01 · Live Public URL Crawl
              </button>
              <button
                type="button"
                onClick={() => setInputMode("trace")}
                className={[
                  "px-3 py-1.5 rounded-md transition-colors",
                  inputMode === "trace"
                    ? "bg-amber-400/15 text-amber-200 border border-amber-400/50"
                    : "text-zinc-400 hover:text-zinc-200",
                ].join(" ")}
              >
                02 · Upload HAR / Access Log
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <button
                type="button"
                onClick={() => extFileRef.current?.click()}
                className="px-2.5 py-1 rounded border border-zinc-800 hover:border-amber-400/60 text-zinc-300"
              >
                + Upload Burp / ZAP / SARIF / Trivy File
              </button>
              <input
                ref={extFileRef}
                type="file"
                accept=".json,.sarif,.xml"
                className="hidden"
                onChange={(e) => handleExternalFile(e.target.files?.[0])}
              />
              <button
                type="button"
                onClick={() => setShowImport((s) => !s)}
                className="px-2.5 py-1 rounded border border-zinc-800 hover:border-amber-400/60 text-amber-300"
              >
                {showImport ? "Hide Tool Import" : "+ Paste Tool Findings"}
              </button>
            </div>
          </div>

          {inputMode === "url" ? (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://example.com (SSRF-guarded public crawl)"
                className="md:col-span-2 rounded-lg border border-zinc-800 bg-zinc-900/70 px-3.5 py-2.5 font-mono text-xs text-zinc-100 focus:border-amber-400/60 focus:outline-none"
              />
              <input
                value={targetName}
                onChange={(e) => setTargetName(e.target.value)}
                placeholder="Optional label (defaults to URL)"
                className="rounded-lg border border-zinc-800 bg-zinc-900/70 px-3.5 py-2.5 font-mono text-xs text-zinc-200 focus:border-amber-400/60 focus:outline-none"
              />
              <p className="md:col-span-3 text-[11px] font-mono text-zinc-500">
                Passively fetches links, forms, inline API routes, robots.txt, sitemap.xml, and OpenAPI/Swagger endpoints using read-only requests while blocking private/loopback targets.
              </p>
            </div>
          ) : (
            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={async (e) => {
                e.preventDefault();
                await handleTraceFile(e.dataTransfer.files?.[0]);
              }}
              className="rounded-lg border border-dashed border-zinc-700/80 bg-zinc-900/30 p-3 space-y-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => traceFileRef.current?.click()}
                    className="px-2.5 py-1 rounded border border-zinc-700 bg-zinc-900 text-zinc-200 hover:border-amber-400/60 font-mono text-[11px]"
                  >
                    + Upload .HAR / .LOG / .JSONL
                  </button>
                  <input
                    ref={traceFileRef}
                    type="file"
                    accept=".har,.json,.jsonl,.log,.txt"
                    className="hidden"
                    onChange={(e) => handleTraceFile(e.target.files?.[0])}
                  />
                  {traceFilename && (
                    <span className="font-mono text-[11px] text-amber-300">
                      Loaded: {traceFilename}
                    </span>
                  )}
                </div>
                <input
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  placeholder="Optional target label"
                  className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1 font-mono text-xs text-zinc-200 w-56 focus:border-amber-400/60 focus:outline-none"
                />
              </div>

              <textarea
                value={rawTrace}
                onChange={(e) => setRawTrace(e.target.value)}
                rows={7}
                spellCheck={false}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 font-mono text-xs text-zinc-200 focus:border-amber-400/60 focus:outline-none"
                placeholder="Drag & drop a browser DevTools .har export, Nginx/Apache combined access log, or JSON/NDJSON HTTP events here..."
              />
            </div>
          )}

          {showImport && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono text-zinc-400">
                <span>
                  Optional Scanner Findings (Burp XML/JSON, OWASP ZAP JSON, Semgrep SARIF 2.1.0, or Trivy JSON — sanitized automatically):
                </span>
                {extFilename && <span className="text-amber-300">{extFilename}</span>}
              </div>
              <textarea
                value={extImport}
                onChange={(e) => setExtImport(e.target.value)}
                rows={4}
                spellCheck={false}
                placeholder="Paste SARIF, Trivy, OWASP ZAP, or Burp export JSON/XML..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 p-2.5 font-mono text-xs text-zinc-300 focus:border-amber-400/60 focus:outline-none"
              />
            </div>
          )}

          {error && (
            <div className="rounded border border-rose-900 bg-rose-950/40 px-3 py-2 text-xs font-mono text-rose-300">
              {error}
            </div>
          )}
        </section>
      )}

      {/* Results Area */}
      {result && (
        <div className="space-y-6 pl-fade-rise">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4 py-3 border-y border-zinc-800/80 font-mono text-xs">
            <div>
              <div className="text-[10px] uppercase text-zinc-500">Observed Events</div>
              <div className="text-lg font-semibold text-zinc-100">{result.sanitization.eventCount}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-zinc-500">Secrets / Tokens Stripped</div>
              <div className="text-lg font-semibold text-emerald-400">{result.sanitization.totalRedacted}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-zinc-500">SYNTRIX Rules</div>
              <div className="text-lg font-semibold text-sky-400">{result.syntrix.candidateRules.length}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-zinc-500">Boundary Findings</div>
              <div className="text-lg font-semibold text-rose-400">{result.findings.length}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-zinc-500">Posture Scorecard</div>
              <div className="text-lg font-semibold text-amber-300">{result.scorecard.score}/100</div>
            </div>
          </div>

          {result.aiSummary && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs text-zinc-200 leading-relaxed">
              <span className="font-mono text-[10px] uppercase tracking-widest text-amber-300 mr-2">
                Gemini Boundary Synthesis ·
              </span>
              {result.aiSummary}
            </div>
          )}

          <div className="flex flex-wrap gap-2 font-mono text-xs">
            {(
              [
                ["graph", "01 · Unified Graph"],
                ["syntrix", "02 · SYNTRIX Workflows"],
                ["ghosttrace", "03 · GHOSTTRACE Matrix"],
                ["findings", `04 · Boundary Verifier (${result.findings.length})`],
                ["trace", "05 · Sanitized Trace"],
                ["exports", "06 · Scorecard & Reports"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setLens(id)}
                className={[
                  "px-3 py-1.5 rounded-md border transition-colors",
                  lens === id
                    ? "border-amber-400/70 bg-amber-400/10 text-amber-200"
                    : "border-zinc-800 bg-zinc-950/50 text-zinc-400 hover:text-zinc-200",
                ].join(" ")}
              >
                {label}
              </button>
            ))}
          </div>

          {lens === "graph" && (
            <section className="rounded-xl border border-zinc-800 bg-zinc-950/75 p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-zinc-200">
                  Unified Intelligence Graph (Roles → Workflows → Resources ← Findings)
                </span>
                <div className="flex gap-3 font-mono text-[10px] text-zinc-400">
                  <span className="text-sky-400">● Role</span>
                  <span className="text-amber-300">● Workflow Step</span>
                  <span className="text-zinc-300">● Resource</span>
                  <span className="text-rose-400">● Finding</span>
                </div>
              </div>

              <div className="w-full max-w-full overflow-x-auto rounded-lg border border-zinc-900 bg-zinc-950 p-2">
                <svg viewBox="0 0 960 400" className="w-full h-[360px]">
                  {graphLayout.edges.map((e, idx) => {
                    const active =
                      !selectedNodeId ||
                      e.from === selectedNodeId ||
                      e.to === selectedNodeId;
                    return (
                      <line
                        key={idx}
                        x1={e.src!.x}
                        y1={e.src!.y}
                        x2={e.dst!.x}
                        y2={e.dst!.y}
                        stroke={e.from.startsWith("find:") ? "#fb7185" : "#3f3f46"}
                        strokeOpacity={active ? 0.75 : 0.14}
                        strokeWidth={e.from.startsWith("find:") ? 1.8 : 1.1}
                      />
                    );
                  })}

                  {graphLayout.positioned.map(({ x, y, node }) => {
                    const color =
                      node.kind === "role"
                        ? "#38bdf8"
                        : node.kind === "workflow"
                        ? "#fcd34d"
                        : node.kind === "finding"
                        ? "#fb7185"
                        : "#a1a1aa";
                    const selected = selectedNodeId === node.id;
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${x},${y})`}
                        onClick={() =>
                          setSelectedNodeId(selected ? null : node.id)
                        }
                        className="cursor-pointer"
                      >
                        <rect
                          x={-72}
                          y={-13}
                          width={144}
                          height={26}
                          rx={6}
                          fill="#09090b"
                          stroke={selected ? "#ffffff" : color}
                          strokeWidth={selected ? 2 : 1.2}
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill="#e4e4e7"
                          fontSize="10"
                          fontFamily="monospace"
                        >
                          {node.label.length > 21
                            ? node.label.slice(0, 20) + "…"
                            : node.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
              {selectedNodeId && (
                <div className="text-xs font-mono text-zinc-400">
                  Selected node: <span className="text-zinc-100">{selectedNodeId}</span>{" "}
                  (click again to clear highlight)
                </div>
              )}
            </section>
          )}

          {lens === "syntrix" && (
            <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-xl border border-zinc-800 bg-zinc-950/75 p-4 space-y-3">
                <h2 className="text-xs font-mono uppercase tracking-widest text-zinc-400">
                  Learned Actor Workflows
                </h2>
                <div className="space-y-3">
                  {result.syntrix.workflows.map((wf) => (
                    <div
                      key={wf.actor}
                      className="rounded-lg border border-zinc-800/80 bg-zinc-900/40 p-3 space-y-1.5 font-mono text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-zinc-100 font-semibold">{wf.actor}</span>
                        <span className="text-[11px] text-amber-300">{wf.role}</span>
                      </div>
                      <div className="text-zinc-400 break-words">
                        {wf.steps.join("  →  ")}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-zinc-800 bg-zinc-950/75 p-4 space-y-3">
                <h2 className="text-xs font-mono uppercase tracking-widest text-zinc-400">
                  Inferred Candidate Business Rules
                </h2>
                <div className="space-y-2.5">
                  {result.syntrix.candidateRules.length === 0 ? (
                    <div className="text-xs text-zinc-500">
                      No multi-step cart/checkout/admin rules triggered in the observed session.
                    </div>
                  ) : (
                    result.syntrix.candidateRules.map((r) => (
                      <div
                        key={r.id}
                        className="rounded-lg border border-zinc-800/80 bg-zinc-900/40 p-3 space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between font-mono text-[11px]">
                          <span className="text-sky-400 font-semibold">{r.id}</span>
                          <span className="text-zinc-500">confidence: {r.confidence}</span>
                        </div>
                        <p className="text-zinc-200">{r.rule}</p>
                        <div className="font-mono text-[10px] text-zinc-500">
                          Evidence: {r.evidenceIds.join(", ")}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </section>
          )}

          {lens === "ghosttrace" && (
            <section className="rounded-xl border border-zinc-800 bg-zinc-950/75 overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="border-b border-zinc-800 bg-zinc-900/50 text-[11px] uppercase text-zinc-400">
                  <tr>
                    <th className="px-4 py-3">Resource</th>
                    {result.ghosttrace.roles.map((r) => (
                      <th key={r} className="px-4 py-3">{r}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {result.ghosttrace.resources.map((res) => (
                    <tr key={res} className="hover:bg-zinc-900/30">
                      <td className="px-4 py-2.5 text-zinc-200 font-semibold">{res}</td>
                      {result.ghosttrace.roles.map((role) => {
                        const cell = result.ghosttrace.matrix[res]?.[role];
                        return (
                          <td key={role} className="px-4 py-2.5">
                            <span
                              className={`inline-block px-2 py-0.5 rounded border text-[10px] ${VERDICT_STYLE[cell?.verdict ?? "UNOBSERVED"]}`}
                            >
                              {cell?.verdict ?? "UNOBSERVED"}
                              {cell && cell.count > 0 ? ` (${cell.statuses.join(",")})` : ""}
                            </span>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {lens === "findings" && (
            <section className="space-y-3">
              {result.findings.length === 0 ? (
                <div className="rounded-xl border border-emerald-900/50 bg-emerald-950/20 p-5 text-xs font-mono text-emerald-300">
                  No trust-boundary violations, privilege leaks, or trace secret exposures were flagged across the observed events.
                </div>
              ) : (
                result.findings.map((f) => {
                  const st = findingStatuses[f.id] ?? f.status;
                  return (
                    <div
                      key={f.id}
                      className="rounded-xl border border-zinc-800 bg-zinc-950/75 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                          <span className="px-2 py-0.5 rounded border border-rose-500/50 bg-rose-500/10 text-rose-300 uppercase">
                            {f.severity}
                          </span>
                          <span className="text-amber-300">{f.source}</span>
                          <span className="text-zinc-500">{f.resource}</span>
                        </div>
                        <div className="text-sm font-semibold text-zinc-100">
                          {f.title}
                        </div>
                        <p className="text-xs text-zinc-400">{f.description}</p>
                        {f.evidenceIds.length > 0 && (
                          <div className="font-mono text-[10px] text-zinc-500">
                            Evidence IDs: {f.evidenceIds.join(", ")}
                          </div>
                        )}
                      </div>

                      <select
                        aria-label="Finding verification status"
                        value={st}
                        onChange={(e) =>
                          setFindingStatuses((prev) => ({
                            ...prev,
                            [f.id]: e.target.value as GoldFindingStatus,
                          }))
                        }
                        className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 font-mono text-xs text-zinc-200 self-start"
                      >
                        <option value="Observed">Observed</option>
                        <option value="Verified">Verified</option>
                        <option value="Rejected">Rejected</option>
                      </select>
                    </div>
                  );
                })
              )}
            </section>
          )}

          {lens === "trace" && (
            <section className="rounded-xl border border-zinc-800 bg-zinc-950/75 divide-y divide-zinc-800/70 max-h-[460px] overflow-auto font-mono text-xs">
              {result.events.map((ev) => (
                <div key={ev.id} className="px-4 py-2.5 flex flex-wrap items-center gap-3 min-w-0">
                  <span className="text-zinc-500 w-16 shrink-0">{ev.id}</span>
                  <span className="text-sky-400 w-28 truncate shrink-0">{ev.role}</span>
                  <span className="text-zinc-400 w-14 shrink-0">{ev.method}</span>
                  <span className="text-zinc-200 flex-1 min-w-0 truncate">{ev.path}</span>
                  <span className={ev.allowed ? "text-emerald-400 shrink-0" : "text-rose-400 shrink-0"}>
                    {ev.status}
                  </span>
                  {ev.bodyPreview && (
                    <div className="w-full text-[11px] text-zinc-400 pl-4 sm:pl-20 break-all">
                      {ev.bodyPreview}
                    </div>
                  )}
                </div>
              ))}
            </section>
          )}

          {lens === "exports" && (
            <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-4 rounded-xl border border-zinc-800 bg-zinc-950/75 p-4 space-y-3">
                <div className="text-xs font-mono uppercase tracking-widest text-amber-300">
                  Trust-Boundary Scorecard ({result.scorecard.score}/100)
                </div>
                <div className="space-y-2.5 text-xs">
                  {result.scorecard.checks.map((chk) => (
                    <div
                      key={chk.id}
                      className="flex items-center justify-between gap-2 border-b border-zinc-900 pb-1.5"
                    >
                      <span className="text-zinc-300">{chk.label}</span>
                      <span className={`font-mono text-[10px] shrink-0 ${CHECK_STATUS_STYLE[chk.status]}`}>
                        {chk.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="lg:col-span-8 rounded-xl border border-zinc-800 bg-zinc-950/75 overflow-hidden">
                <div className="flex flex-wrap items-center gap-2 px-4 py-2.5 border-b border-zinc-800 bg-zinc-900/50 font-mono text-xs">
                  {(["markdown", "html", "csv", "json"] as const).map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => setExportFormat(fmt)}
                      className={
                        exportFormat === fmt
                          ? "text-amber-300 font-semibold uppercase"
                          : "text-zinc-500 hover:text-zinc-200 uppercase"
                      }
                    >
                      {fmt}
                    </button>
                  ))}
                  <button
                    onClick={downloadExport}
                    className="ml-auto px-3 py-1 rounded border border-emerald-800 text-emerald-300 text-[11px]"
                  >
                    Download .{exportFormat === "markdown" ? "md" : exportFormat}
                  </button>
                </div>
                <pre className="p-4 font-mono text-[11px] text-zinc-300 max-h-[380px] overflow-auto whitespace-pre-wrap">
                  {exportPreview}
                </pre>
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
