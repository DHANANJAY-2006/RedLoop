"use client";

import { useEffect, useState } from "react";

export type AppView = "home" | "arena" | "shield" | "eye" | "gpt";

type PreviewModule = Exclude<AppView, "home">;

const HERO_PREVIEWS: Record<
  PreviewModule,
  {
    cmd: string;
    label: string;
    badge: string;
    lines: { tag: string; tone: "rose" | "amber" | "sky" | "emerald" | "zinc"; text: string }[];
    cta: string;
  }
> = {
  arena: {
    cmd: "redloop arena --technique sqli --verify",
    label: "Red-Arena",
    badge: "LIVE LOOP",
    lines: [
      { tag: "RED", tone: "rose", text: "POST /t/login  username=admin' OR '1'='1  → 200 OK" },
      { tag: "LOG", tone: "amber", text: "record#e685  label=attack  latency=0.48ms" },
      { tag: "BLUE", tone: "sky", text: "emitted Sigma rule: path=/login  body_preview|contains: \"'\"" },
      { tag: "GRADE", tone: "emerald", text: "TP 4/4 (100%) · FP 0/200 (0.0%) · score 1.00" },
    ],
    cta: "Launch Red-Arena →",
  },
  shield: {
    cmd: "redloop shield scan --depth deep --gate high",
    label: "Red-Shield",
    badge: "APPSEC",
    lines: [
      { tag: "SAST", tone: "rose", text: "CRITICAL [CWE-798] AWS key hardcoded in app.py:3" },
      { tag: "OSV", tone: "amber", text: "lodash@4.17.20 matched 3 advisories · fix → 4.17.21" },
      { tag: "GATE", tone: "rose", text: "Policy FAIL (fail_on=high) · Risk Score 68 / 100" },
      { tag: "OUT", tone: "emerald", text: "Generated SARIF 2.1.0, CycloneDX SBOM & OpenVEX" },
    ],
    cta: "Launch Red-Shield →",
  },
  eye: {
    cmd: "redloop eye analyze auth_intrusion.log",
    label: "Red-Eye",
    badge: "FORENSICS",
    lines: [
      { tag: "HASH", tone: "emerald", text: "SHA-256 verified · parser=system-log-parser (10 events)" },
      { tag: "CHAIN", tone: "rose", text: "CORR-BRUTE-SUCCESS → CORR-TRANSFER-AFTER-EXEC [92/100]" },
      { tag: "MITRE", tone: "sky", text: "T1110 Brute Force · T1059 Bash · T1041 C2 Exfil" },
      { tag: "IOC", tone: "amber", text: "185.220.101.5 flagged (Tor Exit Node · score 100)" },
    ],
    cta: "Launch Red-Eye →",
  },
  gpt: {
    cmd: "redloop gpt --status",
    label: "Red-GPT",
    badge: "COMING SOON",
    lines: [
      { tag: "INIT", tone: "zinc", text: "Loading RedLoop SecOps Copilot module..." },
      { tag: "STATE", tone: "amber", text: "status=under_construction · release=upcoming" },
      { tag: "SCOPE", tone: "sky", text: "Sigma rule tuning, IOC triage & remediation assistant" },
      { tag: "READY", tone: "emerald", text: "Active modules available: Red-Arena, Red-Shield, Red-Eye" },
    ],
    cta: "View Red-GPT Status →",
  },
};

const TONE_COLOR: Record<string, string> = {
  rose: "text-rose-400",
  amber: "text-amber-300",
  sky: "text-sky-400",
  emerald: "text-emerald-400",
  zinc: "text-zinc-400",
};

export function HomeShowcase({
  onSelectView,
}: {
  onSelectView: (view: AppView) => void;
}) {
  const [previewKey, setPreviewKey] = useState<PreviewModule>("arena");
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    const order: PreviewModule[] = ["arena", "shield", "eye", "gpt"];
    const id = window.setInterval(() => {
      setPreviewKey((cur) => order[(order.indexOf(cur) + 1) % order.length]);
    }, 4500);
    return () => window.clearInterval(id);
  }, [paused]);

  const activePreview = HERO_PREVIEWS[previewKey];

  return (
    <div className="w-full space-y-12 pb-16">
      {/* 1. SPLIT PROOF-IN-HERO */}
      <section className="pl-fade-rise pt-3 md:pt-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
        {/* Left Hook */}
        <div className="lg:col-span-6 space-y-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-red-500/35 bg-red-500/[0.08] px-3 py-1 text-[11px] font-mono uppercase tracking-widest text-red-300">
            <span className="h-1.5 w-1.5 rounded-full bg-red-500 animate-pulse" />
            RedLoop Core · Unified SecOps Suite
          </div>

          <div className="space-y-3">
            <h1 className="text-4xl md:text-5xl font-bold tracking-tight text-white leading-[1.08]">
              Autonomous Offense,{" "}
              <span className="bg-gradient-to-r from-red-400 via-rose-300 to-red-500 bg-clip-text text-transparent">
                Detection &amp; Forensics.
              </span>
            </h1>
            <p className="text-sm md:text-base text-zinc-400 leading-relaxed max-w-xl">
              Attack a sandboxed target with live AI agents, verify Sigma rules
              against benign noise, audit repos &amp; CVEs before release, and
              reconstruct incidents in one cohesive dark-ops workbench.
            </p>
          </div>

          {/* Action Group */}
          <div className="flex flex-wrap items-center gap-3">
            <button
              onClick={() => onSelectView("arena")}
              className="px-6 py-2.5 rounded-full text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_36px_-6px_rgba(239,68,68,0.9)] transition-all hover:scale-[1.02]"
            >
              Launch Red-Arena →
            </button>
            <a
              href="#bento-suite"
              className="px-5 py-2.5 rounded-full text-sm font-semibold border border-zinc-800 bg-zinc-950/70 hover:border-zinc-600 text-zinc-300 hover:text-white transition-all"
            >
              Explore Modules ↓
            </a>
          </div>

          {/* Quick Module Switcher Pills */}
          <div className="pt-1 flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="text-zinc-600 uppercase tracking-wider mr-1">
              Jump to:
            </span>
            {(
              [
                ["arena", "Red-Arena"],
                ["shield", "Red-Shield"],
                ["eye", "Red-Eye"],
                ["gpt", "Red-GPT"],
              ] as const
            ).map(([id, name]) => (
              <button
                key={id}
                onClick={() => onSelectView(id)}
                className="px-2.5 py-1 rounded-md border border-zinc-800/90 bg-zinc-950/60 hover:border-red-500/60 hover:text-red-200 text-zinc-400 transition-colors"
              >
                {name}
              </button>
            ))}
          </div>
        </div>

        {/* Right Proof-in-Hero Interactive Terminal */}
        <div
          className="lg:col-span-6"
          onMouseEnter={() => setPaused(true)}
          onMouseLeave={() => setPaused(false)}
        >
          <div className="rounded-2xl border border-zinc-800/90 bg-zinc-950/85 backdrop-blur-md overflow-hidden shadow-[0_0_60px_-18px_rgba(239,68,68,0.4)]">
            {/* Terminal Chrome + Module Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-zinc-800/90 bg-zinc-900/60">
              <div className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-rose-500/80" />
                <span className="h-2.5 w-2.5 rounded-full bg-amber-400/70" />
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/70" />
                <span className="ml-2 font-mono text-[11px] text-zinc-500">
                  redloop-console
                </span>
              </div>

              <div className="flex items-center gap-1 font-mono text-[10px]">
                {(["arena", "shield", "eye", "gpt"] as const).map((k) => (
                  <button
                    key={k}
                    onClick={() => {
                      setPaused(true);
                      setPreviewKey(k);
                    }}
                    className={[
                      "px-2 py-0.5 rounded border transition-colors uppercase",
                      previewKey === k
                        ? "border-red-500/70 bg-red-500/15 text-red-200"
                        : "border-transparent text-zinc-500 hover:text-zinc-300",
                    ].join(" ")}
                  >
                    {k}
                  </button>
                ))}
              </div>
            </div>

            {/* Live Command Line */}
            <div className="px-4 py-3 border-b border-zinc-900 bg-zinc-950 font-mono text-xs flex items-center justify-between gap-2">
              <div className="truncate">
                <span className="text-red-400 mr-2">$</span>
                <span className="text-zinc-200">{activePreview.cmd}</span>
              </div>
              <span className="flex-shrink-0 px-2 py-0.5 rounded bg-red-500/10 border border-red-500/30 text-[10px] text-red-300">
                {activePreview.badge}
              </span>
            </div>

            {/* Streamed Preview Lines */}
            <div
              key={previewKey}
              className="pl-fade-rise p-4 space-y-2.5 font-mono text-xs min-h-[178px]"
            >
              {activePreview.lines.map((line, i) => (
                <div
                  key={i}
                  className="flex items-start gap-3 rounded-md border border-zinc-900 bg-zinc-900/35 px-3 py-2"
                >
                  <span
                    className={`w-12 flex-shrink-0 font-semibold text-[11px] ${TONE_COLOR[line.tone]}`}
                  >
                    [{line.tag}]
                  </span>
                  <span className="text-zinc-300 leading-snug break-all">
                    {line.text}
                  </span>
                </div>
              ))}
            </div>

            {/* Terminal Action Bar */}
            <div className="px-4 py-2.5 border-t border-zinc-900 bg-zinc-900/40 flex items-center justify-between text-xs">
              <span className="font-mono text-[11px] text-zinc-500">
                Module: <strong className="text-zinc-300">{activePreview.label}</strong>
              </span>
              <button
                onClick={() => onSelectView(previewKey)}
                className="font-mono text-xs font-semibold text-red-400 hover:text-red-300 transition-colors"
              >
                {activePreview.cta}
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* 2. ASYMMETRIC BENTO ARCHITECTURE GRID */}
      <section id="bento-suite" className="space-y-5">
        <div className="flex items-center justify-between gap-4 border-b border-zinc-900 pb-3">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-[0.2em] text-red-400">
              Suite Architecture
            </div>
            <h2 className="text-xl md:text-2xl font-semibold text-zinc-100 tracking-tight mt-0.5">
              Four specialized engines, one continuous loop.
            </h2>
          </div>
          <span className="hidden sm:inline font-mono text-xs text-zinc-500">
            Click any module to enter its workspace
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
          {/* BENTO CELL 1 (7 cols) — Red-Arena + Live Loop Diagram */}
          <div className="md:col-span-7 group rounded-2xl border border-zinc-800/90 bg-zinc-950/75 hover:border-red-500/60 p-6 flex flex-col justify-between gap-6 transition-all">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs uppercase tracking-widest text-rose-400 font-semibold">
                  01 · Red-Arena
                </span>
                <span className="px-2 py-0.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 font-mono text-[10px] text-emerald-300 uppercase">
                  Live Streaming SSE
                </span>
              </div>
              <h3 className="text-xl font-semibold text-white">
                Autonomous Purple-Team Simulation
              </h3>
              <p className="text-xs md:text-sm text-zinc-400 leading-relaxed">
                Watch a Red agent exploit a sandboxed Flask target while a Blue
                analyst writes a Sigma YAML rule and a verifier grades detection
                precision against 200 benign logs in real time.
              </p>

              {/* Visual Loop Schematic */}
              <div className="pt-2 grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-[11px]">
                {[
                  ["Red Agent", "SQLi / Traversal / Brute", "border-rose-500/40 text-rose-300"],
                  ["Target /t", "Structured JSON Logs", "border-amber-400/40 text-amber-300"],
                  ["Blue Agent", "Sigma YAML Rule", "border-sky-500/40 text-sky-300"],
                  ["Verifier", "TP / FP / TTD Score", "border-emerald-500/40 text-emerald-300"],
                ].map(([t, sub, cls]) => (
                  <div
                    key={t}
                    className={`rounded-lg border bg-zinc-900/50 p-2.5 ${cls}`}
                  >
                    <div className="font-semibold">{t}</div>
                    <div className="text-[10px] text-zinc-500 mt-0.5">{sub}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-zinc-900">
              <span className="font-mono text-[11px] text-zinc-500">
                Includes Narrator Recap &amp; Replay Mode
              </span>
              <button
                onClick={() => onSelectView("arena")}
                className="px-4 py-1.5 rounded-full bg-red-600/90 hover:bg-red-500 text-xs font-semibold text-white transition-colors"
              >
                Open Red-Arena →
              </button>
            </div>
          </div>

          {/* BENTO CELL 2 (5 cols) — Red-Shield + Policy/Artifact Badges */}
          <div className="md:col-span-5 group rounded-2xl border border-zinc-800/90 bg-zinc-950/75 hover:border-amber-400/60 p-6 flex flex-col justify-between gap-5 transition-all">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs uppercase tracking-widest text-amber-300 font-semibold">
                  02 · Red-Shield
                </span>
                <span className="px-2 py-0.5 rounded-full border border-amber-500/40 bg-amber-500/10 font-mono text-[10px] text-amber-300 uppercase">
                  Pre-Release Gate
                </span>
              </div>
              <h3 className="text-xl font-semibold text-white">
                AppSec Posture &amp; Evidence Engine
              </h3>
              <p className="text-xs md:text-sm text-zinc-400 leading-relaxed">
                Audit code snippets, query OSV.dev for package CVEs with noise
                triage, probe live HTTP headers/CORS, and audit GitHub Actions
                workflows.
              </p>

              <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
                {[
                  ["SAST + Secrets", "CWE & line matching"],
                  ["OSV.dev CVEs", "Risk score 0–100"],
                  ["HTTP + SSRF Guard", "Headers / CORS / /t"],
                  ["Release Artifacts", "SARIF · SBOM · VEX"],
                ].map(([title, sub]) => (
                  <div
                    key={title}
                    className="rounded-lg border border-zinc-800/90 bg-zinc-900/45 p-2.5"
                  >
                    <div className="text-zinc-200 font-semibold">{title}</div>
                    <div className="text-[10px] text-zinc-500">{sub}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-zinc-900">
              <span className="font-mono text-[11px] text-zinc-500">
                Baseline Diffing + PASS/FAIL Gate
              </span>
              <button
                onClick={() => onSelectView("shield")}
                className="px-4 py-1.5 rounded-full border border-zinc-700 hover:border-amber-400/70 hover:text-amber-200 text-xs font-semibold text-zinc-200 transition-colors"
              >
                Open Red-Shield →
              </button>
            </div>
          </div>

          {/* BENTO CELL 3 (5 cols) — Red-Eye Forensics */}
          <div className="md:col-span-5 group rounded-2xl border border-zinc-800/90 bg-zinc-950/75 hover:border-sky-400/60 p-6 flex flex-col justify-between gap-5 transition-all">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs uppercase tracking-widest text-sky-400 font-semibold">
                  03 · Red-Eye
                </span>
                <span className="px-2 py-0.5 rounded-full border border-sky-500/40 bg-sky-500/10 font-mono text-[10px] text-sky-300 uppercase">
                  Forensics Lab
                </span>
              </div>
              <h3 className="text-xl font-semibold text-white">
                Incident Timeline &amp; MITRE Investigation
              </h3>
              <p className="text-xs md:text-sm text-zinc-400 leading-relaxed">
                Ingest raw logs, JSON, CSV, Windows .REG, XML, or binary .PCAPs
                with SHA-256 custody hashing, multi-stage attack chains, IOC
                reputation, and RAG Q&amp;A.
              </p>

              <div className="flex flex-wrap gap-1.5 pt-1 font-mono text-[10px]">
                {[
                  "SHA-256 Custody",
                  "PCAP / REG / LOG",
                  "21 MITRE Rules",
                  "Anomaly Radar",
                  "Threat IOCs",
                  "Editable Report",
                  "RAG Copilot",
                ].map((chip) => (
                  <span
                    key={chip}
                    className="px-2 py-1 rounded border border-zinc-800 bg-zinc-900/60 text-zinc-300"
                  >
                    {chip}
                  </span>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-zinc-900">
              <span className="font-mono text-[11px] text-zinc-500">
                7 Interactive Investigation Lenses
              </span>
              <button
                onClick={() => onSelectView("eye")}
                className="px-4 py-1.5 rounded-full border border-zinc-700 hover:border-sky-400/70 hover:text-sky-200 text-xs font-semibold text-zinc-200 transition-colors"
              >
                Open Red-Eye →
              </button>
            </div>
          </div>

          {/* BENTO CELL 4 (7 cols) — Red-GPT + Code-First Sigma/Policy Proof */}
          <div className="md:col-span-7 rounded-2xl border border-zinc-800/90 bg-zinc-950/75 p-6 grid grid-cols-1 sm:grid-cols-12 gap-5 items-stretch">
            <div className="sm:col-span-6 flex flex-col justify-between gap-4">
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs uppercase tracking-widest text-red-400 font-semibold">
                    04 · Red-GPT
                  </span>
                  <span className="px-2 py-0.5 rounded-full border border-red-500/40 bg-red-500/10 font-mono text-[10px] text-red-300 uppercase">
                    Under Construction
                  </span>
                </div>
                <h3 className="text-lg font-semibold text-white">
                  Interactive Security Copilot
                </h3>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  Upcoming conversational assistant to query RedLoop telemetry,
                  explain exploit mechanics safely, tune Sigma detections, and
                  draft remediation plans.
                </p>
              </div>

              <button
                onClick={() => onSelectView("gpt")}
                className="w-fit px-4 py-1.5 rounded-full border border-zinc-700 hover:border-red-500/60 hover:text-red-200 text-xs font-semibold text-zinc-200 transition-colors"
              >
                View Red-GPT Status →
              </button>
            </div>

            {/* Embedded Code-First Sigma Preview */}
            <div className="sm:col-span-6 rounded-xl border border-zinc-800 bg-zinc-900/50 overflow-hidden flex flex-col">
              <div className="px-3 py-1.5 border-b border-zinc-800 text-[10px] font-mono uppercase tracking-wider text-zinc-500 flex items-center justify-between">
                <span>sigma-detection.yml</span>
                <span className="text-emerald-400">verified 1.00</span>
              </div>
              <pre className="p-3 font-mono text-[11px] leading-relaxed text-zinc-300 overflow-x-auto flex-1">
{`title: SQLi Login Bypass
logsource:
  product: webapp
  service: access
detection:
  selection:
    path: /login
    body_preview|contains:
      - "'"
      - "--"
  condition: selection`}
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* 3. CONTINUOUS SECURITY PIPELINE STRIP */}
      <section className="rounded-2xl border border-zinc-800/80 bg-zinc-950/60 p-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 text-xs">
          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-widest text-amber-300">
              Before Deploy · Harden
            </div>
            <div className="text-sm font-semibold text-zinc-100">
              Gate secrets, CVEs &amp; CI configs
            </div>
            <p className="text-zinc-400 leading-relaxed">
              Run <span className="text-zinc-200">Red-Shield</span> to score
              code and dependencies via OSV.dev, enforce policy gates, and export
              SARIF 2.1.0 + CycloneDX SBOMs.
            </p>
          </div>

          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-widest text-rose-400">
              During Test · Validate
            </div>
            <div className="text-sm font-semibold text-zinc-100">
              Stress-test detections autonomously
            </div>
            <p className="text-zinc-400 leading-relaxed">
              Launch <span className="text-zinc-200">Red-Arena</span> so Red and
              Blue agents continuously attack, synthesize Sigma rules, and verify
              false-positive rates.
            </p>
          </div>

          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-widest text-sky-400">
              Post Incident · Reconstruct
            </div>
            <div className="text-sm font-semibold text-zinc-100">
              Correlate timelines &amp; MITRE chains
            </div>
            <p className="text-zinc-400 leading-relaxed">
              Drop artifacts into <span className="text-zinc-200">Red-Eye</span>{" "}
              for SHA-256 chain of custody, behavioral outlier detection, IOC
              triage, and RAG Q&amp;A.
            </p>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="pt-4 border-t border-zinc-900 flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-500">
        <div>
          Built by{" "}
          <a
            href="https://github.com/DHANANJAY-2006"
            className="underline decoration-dotted hover:text-zinc-300"
          >
            @DHANANJAY-2006
          </a>
          .
        </div>
        <div className="flex items-center gap-4">
          <a
            href="https://github.com/DHANANJAY-2006/RedLoop"
            className="underline decoration-dotted hover:text-zinc-300"
          >
            Source
          </a>
          <span>Synthetic targets, logs &amp; corpora — educational security suite.</span>
        </div>
      </footer>
    </div>
  );
}
