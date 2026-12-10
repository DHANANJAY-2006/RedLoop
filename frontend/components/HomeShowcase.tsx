"use client";

export type AppView = "home" | "arena" | "shield" | "eye" | "gpt";

const MODULES: {
  id: Exclude<AppView, "home">;
  step: string;
  name: string;
  tagline: string;
  status: "Live" | "Under Construction";
  description: string;
  capabilities: string[];
  cta: string;
  accent: string;
}[] = [
  {
    id: "arena",
    step: "01",
    name: "Red-Arena",
    tagline: "Autonomous Red-vs-Blue Simulation",
    status: "Live",
    description:
      "A Red AI agent probes a sandboxed vulnerable web target while a Blue AI agent reads live access logs, writes a Sigma detection rule, and an inline verifier grades true/false positives.",
    capabilities: [
      "SQL Injection, Path Traversal & Brute Force",
      "Real-time SSE agent reasoning & log stream",
      "Inline Sigma YAML evaluation (TP / FP / TTD)",
      "Narrated campaign recap with replay fallback",
    ],
    cta: "Launch Red-Arena →",
    accent: "border-rose-500/40 hover:border-rose-500/80",
  },
  {
    id: "shield",
    step: "02",
    name: "Red-Shield",
    tagline: "AppSec Posture & Release Evidence",
    status: "Live",
    description:
      "Pre-release security engine scanning source code, npm/PyPI dependencies via OSV.dev, live HTTP endpoints, and GitHub repositories — enforcing release policy gates and exporting standard evidence.",
    capabilities: [
      "Static Code Audit (SAST, secrets, injection, CWEs)",
      "OSV.dev CVE lookup, noise triage & risk score 0–100",
      "SSRF-safe HTTP blackbox probe & /t sandbox scan",
      "SARIF 2.1.0, CycloneDX SBOM, OpenVEX & Fix Briefs",
    ],
    cta: "Launch Red-Shield →",
    accent: "border-amber-500/40 hover:border-amber-400/80",
  },
  {
    id: "eye",
    step: "03",
    name: "Red-Eye",
    tagline: "Digital Forensics & Incident Reconstruction",
    status: "Live",
    description:
      "Multi-format forensic artifact ingestion with SHA-256 chain of custody, chronological timeline reconstruction, MITRE ATT&CK mapping, attack chain correlation, IOC reputation, and RAG Q&A.",
    capabilities: [
      "Parses LOG, JSON, CSV, .REG, XML/EVTX & binary .PCAP",
      "Multi-stage correlation (brute force → shell → exfil)",
      "MITRE ATT&CK matrix & behavioral anomaly radar",
      "Human-reviewed forensic report & RAG Case Copilot",
    ],
    cta: "Launch Red-Eye →",
    accent: "border-sky-500/40 hover:border-sky-400/80",
  },
  {
    id: "gpt",
    step: "04",
    name: "Red-GPT",
    tagline: "Security & Detection Copilot",
    status: "Under Construction",
    description:
      "Upcoming conversational security assistant designed to help analysts analyze findings, explain detection signatures, and draft remediation guidance across RedLoop workflows.",
    capabilities: [
      "Interactive Q&A grounded in security telemetry",
      "Detection engineering & Sigma rule tuning help",
      "Structured remediation & triage explanations",
      "Authorized defensive & educational security scope",
    ],
    cta: "View Red-GPT Status →",
    accent: "border-red-500/35 hover:border-red-500/70",
  },
];

export function HomeShowcase({
  onSelectView,
}: {
  onSelectView: (view: AppView) => void;
}) {
  return (
    <div className="w-full space-y-10 pb-14">
      {/* Hero Banner */}
      <section className="pl-fade-rise pt-4 md:pt-8 space-y-6">
        <div className="inline-flex items-center gap-2 rounded-full border border-red-500/40 bg-red-500/10 px-3 py-1 text-[11px] font-mono uppercase tracking-widest text-red-300">
          <span className="h-1.5 w-1.5 rounded-full bg-red-500 animate-pulse" />
          RedLoop Security Suite · Autonomous Offense, Posture &amp; Forensics
        </div>

        <div className="max-w-3xl space-y-3">
          <h1 className="text-3xl md:text-5xl font-bold tracking-tight text-zinc-100 leading-[1.1]">
            Simulate attacks. Harden code.{" "}
            <span className="text-red-400">Reconstruct incidents.</span>
          </h1>
          <p className="text-sm md:text-base text-zinc-400 leading-relaxed">
            RedLoop brings autonomous purple-team simulation, pre-release AppSec
            auditing, and digital forensics investigation into one unified
            workspace — powered by live AI agents, deterministic rule engines,
            and verifiable security standards.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={() => onSelectView("arena")}
            className="px-6 py-2.5 rounded-full text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_32px_-6px_rgba(239,68,68,0.9)] transition-all hover:scale-[1.02]"
          >
            Launch Red-Arena →
          </button>
          <button
            onClick={() => onSelectView("shield")}
            className="px-5 py-2.5 rounded-full text-sm font-semibold border border-zinc-700 bg-zinc-950/70 hover:border-red-500/60 hover:text-red-200 text-zinc-200 transition-all"
          >
            Open Red-Shield
          </button>
          <button
            onClick={() => onSelectView("eye")}
            className="px-5 py-2.5 rounded-full text-sm font-semibold border border-zinc-700 bg-zinc-950/70 hover:border-red-500/60 hover:text-red-200 text-zinc-200 transition-all"
          >
            Open Red-Eye
          </button>
        </div>
      </section>

      {/* Capabilities Snapshot Strip */}
      <section className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          ["03", "Purple Campaigns", "SQLi, Path Traversal & Brute Force"],
          ["04", "Shield Scanners", "SAST, OSV CVEs, Live HTTP & GitHub"],
          ["06", "Forensic Parsers", "LOG, JSON, CSV, REG, XML & PCAP"],
          ["04", "Evidence Outputs", "Sigma YAML, SARIF, CycloneDX & OpenVEX"],
        ].map(([num, title, sub]) => (
          <div
            key={title}
            className="rounded-xl border border-zinc-800/90 bg-zinc-950/65 p-4 space-y-1"
          >
            <div className="font-mono text-xl font-bold text-red-400 tabular-nums">
              {num}
            </div>
            <div className="text-xs font-semibold text-zinc-100">{title}</div>
            <div className="text-[11px] text-zinc-500">{sub}</div>
          </div>
        ))}
      </section>

      {/* Suite Modules Grid */}
      <section id="modules" className="space-y-4">
        <div className="flex items-center gap-3">
          <span className="h-px flex-1 bg-zinc-900" aria-hidden />
          <h2 className="text-xs uppercase tracking-[0.2em] font-semibold text-zinc-400">
            Platform Modules
          </h2>
          <span className="h-px flex-1 bg-zinc-900" aria-hidden />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {MODULES.map((m) => (
            <div
              key={m.id}
              className={`rounded-xl border bg-zinc-950/70 p-5 md:p-6 flex flex-col justify-between gap-5 transition-all ${m.accent}`}
            >
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-xs text-red-400 font-semibold">
                      {m.step}
                    </span>
                    <h3 className="text-lg font-semibold text-zinc-100 tracking-tight">
                      {m.name}
                    </h3>
                  </div>
                  <span
                    className={[
                      "px-2 py-0.5 rounded-full border font-mono text-[10px] uppercase tracking-wider",
                      m.status === "Live"
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-red-500/40 bg-red-500/10 text-red-300",
                    ].join(" ")}
                  >
                    {m.status}
                  </span>
                </div>

                <div className="text-xs font-mono uppercase tracking-wider text-zinc-500">
                  {m.tagline}
                </div>

                <p className="text-xs md:text-sm text-zinc-300 leading-relaxed">
                  {m.description}
                </p>

                <ul className="space-y-1.5 pt-1 text-xs font-mono text-zinc-400">
                  {m.capabilities.map((cap) => (
                    <li key={cap} className="flex items-start gap-2">
                      <span className="text-red-400">›</span>
                      <span>{cap}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                onClick={() => onSelectView(m.id)}
                className="w-full py-2.5 rounded-lg border border-zinc-800 bg-zinc-900/70 hover:border-red-500/70 hover:bg-red-500/10 hover:text-red-100 text-xs font-semibold text-zinc-200 transition-all"
              >
                {m.cta}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* End-to-End Lifecycle */}
      <section className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-5 md:p-6 space-y-4">
        <div className="text-xs uppercase tracking-[0.2em] font-semibold text-zinc-400">
          Security Lifecycle &amp; Architecture
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          {[
            [
              "1. Pre-Release (Red-Shield)",
              "Catch leaked secrets, vulnerable packages, and risky workflows before shipping; enforce policy gates and export SARIF/SBOM/VEX.",
            ],
            [
              "2. Live Simulation (Red-Arena)",
              "Run autonomous Red attacks against a sandboxed target and auto-generate & grade Sigma rules against 200 benign baseline logs.",
            ],
            [
              "3. Forensics (Red-Eye)",
              "Ingest logs, registry hives, JSON, or PCAPs with SHA-256 integrity, correlate MITRE chains, score anomalies, and query via RAG.",
            ],
            [
              "4. Copilot (Red-GPT · Planned)",
              "Interactive conversational security workspace coming soon to tie together triage, Sigma rule tuning, and remediation guidance.",
            ],
          ].map(([title, desc]) => (
            <div
              key={title}
              className="rounded-lg border border-zinc-800/80 bg-zinc-900/40 p-3.5 space-y-1.5"
            >
              <div className="font-semibold text-zinc-100">{title}</div>
              <p className="text-zinc-400 leading-relaxed">{desc}</p>
            </div>
          ))}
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
          <span>Demo &amp; educational security suite — synthetic targets and corpora.</span>
        </div>
      </footer>
    </div>
  );
}
