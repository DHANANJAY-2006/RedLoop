"use client";

import { useEffect, useState } from "react";

export type AppView = "home" | "arena" | "shield" | "eye" | "gpt";

type PreviewModule = Exclude<AppView, "home">;

const HERO_PREVIEWS: Record<
  PreviewModule,
  {
    cmd: string;
    label: string;
    lines: { tag: string; tone: "rose" | "amber" | "sky" | "emerald" | "zinc"; text: string }[];
    cta: string;
  }
> = {
  arena: {
    cmd: "redloop arena --technique sqli --verify",
    label: "Red-Arena",
    lines: [
      { tag: "RED", tone: "rose", text: "POST /t/login  username=admin' OR '1'='1  → 200 OK" },
      { tag: "TARGET", tone: "amber", text: "record#e685  label=attack  latency=0.48ms" },
      { tag: "BLUE", tone: "sky", text: "sigma rule emitted: path=/login  body_preview|contains: \"'\"" },
      { tag: "SCORE", tone: "emerald", text: "TP 4/4 (100%) · FP 0/200 (0.0%) · score 1.00" },
    ],
    cta: "Open Red-Arena →",
  },
  shield: {
    cmd: "redloop shield scan --depth deep --gate high",
    label: "Red-Shield",
    lines: [
      { tag: "SAST", tone: "rose", text: "CRITICAL [CWE-798] AWS key hardcoded in app.py:3" },
      { tag: "OSV", tone: "amber", text: "lodash@4.17.20 matched 3 advisories · fix → 4.17.21" },
      { tag: "GATE", tone: "rose", text: "Policy FAIL (fail_on=high) · Risk Score 68 / 100" },
      { tag: "EXPORT", tone: "emerald", text: "SARIF 2.1.0, CycloneDX 1.5 SBOM & OpenVEX ready" },
    ],
    cta: "Open Red-Shield →",
  },
  eye: {
    cmd: "redloop eye analyze auth_intrusion.log",
    label: "Red-Eye",
    lines: [
      { tag: "CUSTODY", tone: "emerald", text: "SHA-256 verified · system-log-parser (10 events)" },
      { tag: "CHAIN", tone: "rose", text: "CORR-BRUTE-SUCCESS → CORR-TRANSFER-AFTER-EXEC [92/100]" },
      { tag: "MITRE", tone: "sky", text: "T1110 Brute Force · T1059 Bash · T1041 C2 Exfil" },
      { tag: "IOC", tone: "amber", text: "185.220.101.5 flagged (Tor Exit Node · score 100)" },
    ],
    cta: "Open Red-Eye →",
  },
  gpt: {
    cmd: "redloop gpt --status",
    label: "Red-GPT",
    lines: [
      { tag: "INIT", tone: "zinc", text: "Loading RedLoop SecOps Copilot module..." },
      { tag: "STATUS", tone: "amber", text: "under_construction · release=upcoming" },
      { tag: "SCOPE", tone: "sky", text: "Sigma rule tuning, IOC triage & remediation assistant" },
      { tag: "ACTIVE", tone: "emerald", text: "Available now: Red-Arena, Red-Shield, Red-Eye" },
    ],
    cta: "View Status →",
  },
};

const MODULES: {
  id: Exclude<AppView, "home">;
  num: string;
  name: string;
  subtitle: string;
  live: boolean;
  description: string;
  highlights: string[];
  cta: string;
}[] = [
  {
    id: "arena",
    num: "01",
    name: "Red-Arena",
    subtitle: "Autonomous Purple-Team Simulation",
    live: true,
    description:
      "A Red AI agent probes an intentionally vulnerable target while a Blue AI agent reads live access logs and writes a Sigma YAML detection rule graded against 200 benign baseline records.",
    highlights: [
      "SQL Injection, Path Traversal & Credential Brute Force campaigns",
      "Real-time SSE agent reasoning, Sigma syntax highlighting & narrator recap",
    ],
    cta: "Launch Red-Arena",
  },
  {
    id: "shield",
    num: "02",
    name: "Red-Shield",
    subtitle: "AppSec Posture & Release Evidence",
    live: true,
    description:
      "Pre-release security engine scanning source code, npm/PyPI dependencies via OSV.dev, live HTTP endpoints, and GitHub repositories — enforcing release gates and exporting verifiable artifacts.",
    highlights: [
      "Static SAST & secret patterns, OSV.dev CVE noise triage, and SSRF-safe HTTP probes",
      "Baseline diffing, 0–100 risk score, SARIF 2.1.0, CycloneDX SBOM & OpenVEX exports",
    ],
    cta: "Launch Red-Shield",
  },
  {
    id: "eye",
    num: "03",
    name: "Red-Eye",
    subtitle: "Digital Forensics & Incident Reconstruction",
    live: true,
    description:
      "Multi-format forensic ingestion with SHA-256 chain of custody, chronological timeline reconstruction, MITRE ATT&CK correlation, behavioral outlier detection, and RAG investigation.",
    highlights: [
      "Parses LOG, JSON, CSV, Windows .REG, XML/EVTX & classic binary .PCAP captures",
      "21 MITRE ATT&CK rules, IOC reputation intelligence, editable reports & Case Copilot",
    ],
    cta: "Launch Red-Eye",
  },
  {
    id: "gpt",
    num: "04",
    name: "Red-GPT",
    subtitle: "Security & Detection Copilot",
    live: false,
    description:
      "Upcoming conversational assistant designed to analyze findings, tune Sigma rules, and explain remediation workflows across authorized RedLoop telemetry.",
    highlights: [
      "Currently under construction — planned integration across Arena, Shield & Eye",
    ],
    cta: "View Status",
  },
];

const TONE_COLOR: Record<string, string> = {
  rose: "text-rose-400",
  amber: "text-amber-300",
  sky: "text-sky-400",
  emerald: "text-emerald-400",
  zinc: "text-zinc-500",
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
    <div className="w-full space-y-16 pb-16">
      {/* 1. Classic Editorial Split Hero */}
      <section className="pl-fade-rise pt-6 md:pt-12 pb-12 border-b border-zinc-800/70 grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
        <div className="lg:col-span-6 space-y-6">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.2em] text-red-400">
            <span className="h-1.5 w-1.5 rounded-full bg-red-500 animate-pulse" />
            <span>Autonomous Security Operations</span>
          </div>

          <h1 className="text-4xl md:text-5xl font-semibold tracking-tight text-white leading-[1.1]">
            Simulate attacks. Harden code.{" "}
            <span className="text-zinc-400 font-normal">
              Reconstruct incidents.
            </span>
          </h1>

          <p className="text-sm md:text-base text-zinc-400 leading-relaxed max-w-lg">
            RedLoop unifies autonomous Red-vs-Blue detection simulation,
            pre-release AppSec auditing, and digital forensics into one minimal,
            verifiable engineering suite.
          </p>

          <div className="flex flex-wrap items-center gap-5 pt-1">
            <button
              onClick={() => onSelectView("arena")}
              className="px-6 py-2.5 rounded-full text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_32px_-8px_rgba(239,68,68,0.85)] transition-all"
            >
              Launch Red-Arena →
            </button>
            <a
              href="#suite-modules"
              className="text-sm font-medium text-zinc-300 hover:text-white underline decoration-zinc-700 underline-offset-4 hover:decoration-red-400 transition-colors"
            >
              Explore modules ↓
            </a>
          </div>
        </div>

        {/* Single Clean Console Preview */}
        <div
          className="lg:col-span-6"
          onMouseEnter={() => setPaused(true)}
          onMouseLeave={() => setPaused(false)}
        >
          <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/80 backdrop-blur-md overflow-hidden shadow-[0_20px_60px_-24px_rgba(0,0,0,0.9)]">
            <div className="flex items-center justify-between px-4 py-2.5 border-b border-zinc-800/80 bg-zinc-900/40">
              <div className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-zinc-700" />
                <span className="h-2 w-2 rounded-full bg-zinc-700" />
                <span className="h-2 w-2 rounded-full bg-zinc-700" />
                <span className="ml-2 font-mono text-[11px] text-zinc-500">
                  redloop
                </span>
              </div>

              <div className="flex items-center gap-3 font-mono text-[11px]">
                {(["arena", "shield", "eye", "gpt"] as const).map((k) => (
                  <button
                    key={k}
                    onClick={() => {
                      setPaused(true);
                      setPreviewKey(k);
                    }}
                    className={
                      previewKey === k
                        ? "text-red-400 font-semibold"
                        : "text-zinc-500 hover:text-zinc-300 transition-colors"
                    }
                  >
                    {k}
                  </button>
                ))}
              </div>
            </div>

            <div className="px-4 py-2.5 border-b border-zinc-900 font-mono text-xs text-zinc-300 truncate">
              <span className="text-red-400 mr-2">$</span>
              {activePreview.cmd}
            </div>

            <div
              key={previewKey}
              className="pl-fade-rise px-4 py-4 space-y-2.5 font-mono text-xs min-h-[144px]"
            >
              {activePreview.lines.map((line, i) => (
                <div key={i} className="flex items-baseline gap-3">
                  <span
                    className={`w-16 flex-shrink-0 text-[11px] font-semibold ${TONE_COLOR[line.tone]}`}
                  >
                    {line.tag}
                  </span>
                  <span className="text-zinc-300 leading-relaxed break-all">
                    {line.text}
                  </span>
                </div>
              ))}
            </div>

            <div className="px-4 py-2.5 border-t border-zinc-900 flex items-center justify-between text-xs font-mono">
              <span className="text-zinc-500">{activePreview.label}</span>
              <button
                onClick={() => onSelectView(previewKey)}
                className="text-red-400 hover:text-red-300 transition-colors"
              >
                {activePreview.cta}
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* 2. Classic Editorial Module List (clean hairline separation, zero boxes) */}
      <section id="suite-modules" className="space-y-4">
        <div className="flex items-baseline justify-between gap-4 pb-2">
          <h2 className="text-xs font-mono uppercase tracking-[0.22em] text-zinc-500">
            Suite Modules
          </h2>
          <span className="text-xs font-mono text-zinc-600">
            Select a workspace
          </span>
        </div>

        <div className="divide-y divide-zinc-800/70 border-y border-zinc-800/70">
          {MODULES.map((m) => (
            <div
              key={m.id}
              className="py-8 px-2 -mx-2 rounded-lg hover:bg-white/[0.015] transition-colors grid grid-cols-1 md:grid-cols-12 gap-6 items-start"
            >
              {/* Left: Identity & Status */}
              <div className="md:col-span-4 space-y-1.5">
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs text-red-400">
                    {m.num}
                  </span>
                  <h3 className="text-xl font-semibold text-zinc-100 tracking-tight">
                    {m.name}
                  </h3>
                </div>
                <div className="text-xs text-zinc-400">{m.subtitle}</div>
                <div className="pt-1 inline-flex items-center gap-1.5 font-mono text-[11px] text-zinc-500">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      m.live ? "bg-emerald-400" : "bg-red-400 animate-pulse"
                    }`}
                  />
                  <span>{m.live ? "Active" : "Under Construction"}</span>
                </div>
              </div>

              {/* Middle: Clean Prose & Capabilities */}
              <div className="md:col-span-6 space-y-3">
                <p className="text-sm text-zinc-300 leading-relaxed">
                  {m.description}
                </p>
                <ul className="space-y-1 text-xs font-mono text-zinc-500">
                  {m.highlights.map((h) => (
                    <li key={h}>— {h}</li>
                  ))}
                </ul>
              </div>

              {/* Right: Clean CTA */}
              <div className="md:col-span-2 flex md:justify-end items-center">
                <button
                  onClick={() => onSelectView(m.id)}
                  className="text-xs font-mono font-semibold text-red-400 hover:text-red-300 underline decoration-zinc-800 underline-offset-4 hover:decoration-red-400 transition-colors"
                >
                  {m.cta} →
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* 3. Classic Three-Column Lifecycle Strip (borderless typography) */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-10 pt-2">
        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
            01 · Before Release
          </div>
          <h3 className="text-base font-semibold text-zinc-100">
            Harden code &amp; dependencies
          </h3>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Audit source patterns, query OSV.dev advisories, verify HTTP
            headers, and export SARIF 2.1.0, CycloneDX SBOM, and OpenVEX
            evidence via Red-Shield.
          </p>
        </div>

        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
            02 · Continuous Validation
          </div>
          <h3 className="text-base font-semibold text-zinc-100">
            Stress-test detections live
          </h3>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Run autonomous Red attacks against a sandboxed target and benchmark
            Blue&apos;s generated Sigma rules against 200 benign logs in
            Red-Arena.
          </p>
        </div>

        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
            03 · Incident Response
          </div>
          <h3 className="text-base font-semibold text-zinc-100">
            Reconstruct forensic timelines
          </h3>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Hash artifacts with SHA-256, map 21 MITRE ATT&amp;CK rules,
            correlate multi-stage attack chains, and query logs via RAG in
            Red-Eye.
          </p>
        </div>
      </section>

      {/* Classic Minimal Footer */}
      <footer className="pt-8 border-t border-zinc-800/70 flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-500">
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
