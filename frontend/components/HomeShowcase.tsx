"use client";

import { useState } from "react";

export type AppView = "home" | "arena" | "shield" | "eye" | "gold" | "gpt";

type ModuleId = Exclude<AppView, "home">;

const MODULES: {
  id: ModuleId;
  num: string;
  name: string;
  subtitle: string;
  live: boolean;
  screenTag: string;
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
    screenTag: "arena · live simulation",
    description:
      "A Red AI agent probes a sandboxed vulnerable web app while a Blue AI agent reads live access logs, writes a Sigma YAML detection rule, and an inline verifier scores true and false positives.",
    highlights: [
      "SQL Injection, Path Traversal & Credential Brute Force",
      "Real-time SSE agent stream & Sigma rule syntax highlighting",
      "Evaluated against 200 benign traffic logs with wizard recap",
    ],
    cta: "Launch Red-Arena →",
  },
  {
    id: "shield",
    num: "02",
    name: "Red-Shield",
    subtitle: "AppSec Posture & Release Evidence",
    live: true,
    screenTag: "shield · appsec gate",
    description:
      "Pre-release security engine scanning source code, npm/PyPI dependencies via OSV.dev, live HTTP endpoints, and GitHub repositories — enforcing policy gates and exporting standard artifacts.",
    highlights: [
      "Static SAST & secret patterns with CWE mapping",
      "OSV.dev CVE matching, noise triage & 0–100 risk score",
      "SARIF 2.1.0, CycloneDX SBOM, OpenVEX & Fix Brief exports",
    ],
    cta: "Launch Red-Shield →",
  },
  {
    id: "eye",
    num: "03",
    name: "Red-Eye",
    subtitle: "Digital Forensics & Incident Reconstruction",
    live: true,
    screenTag: "eye · forensics lab",
    description:
      "Multi-format forensic artifact ingestion with SHA-256 chain of custody, chronological timeline reconstruction, MITRE ATT&CK correlation, behavioral outlier detection, and RAG Q&A.",
    highlights: [
      "Parses LOG, JSON, CSV, Windows .REG, XML & binary .PCAP",
      "Multi-stage attack chains & 21 MITRE ATT&CK rules",
      "Threat IOC reputation board, editable reports & Case Copilot",
    ],
    cta: "Launch Red-Eye →",
  },
  {
    id: "gold",
    num: "04",
    name: "Red-Gold",
    subtitle: "Behavioral Model & Trust Boundaries",
    live: true,
    screenTag: "gold · syntrix + ghosttrace",
    description:
      "Sanitizes HTTP traces, connects requests into SYNTRIX stateful workflows, maps GHOSTTRACE role-vs-resource permissions into one graph, and runs passive verification against Northstar scenarios.",
    highlights: [
      "Observer Sanitizer strips tokens, cookies, passwords & emails",
      "SYNTRIX workflows + GHOSTTRACE Role × Resource access matrix",
      "Unified Intelligence Graph, tool import & JSON/MD/HTML/CSV exports",
    ],
    cta: "Launch Red-Gold →",
  },
  {
    id: "gpt",
    num: "05",
    name: "Red-GPT",
    subtitle: "Security & Detection Copilot",
    live: false,
    screenTag: "gpt · under construction",
    description:
      "Upcoming conversational assistant designed to analyze findings, tune Sigma detection rules, and explain remediation workflows across authorized RedLoop telemetry.",
    highlights: [
      "Currently under construction for future release",
      "Planned integration across Arena, Shield, Eye & Gold",
      "Authorized defensive & educational security scope",
    ],
    cta: "View Red-GPT Status →",
  },
];

function RedMacBook3D({ screenLabel }: { screenLabel: string }) {
  const KEY_COUNT = 58;
  const FKEY_COUNT = 16;

  return (
    <div className="relative flex items-center justify-center w-full h-[260px] md:h-[300px] select-none">
      <div className="transform scale-[1.35] md:scale-[1.48]">
        <div
          className="macbook-container"
          style={{
            width: 150,
            height: 96,
            position: "relative",
          }}
        >
          <div
            className="macbook-inner mb-anim-rotate"
            style={{
              zIndex: 20,
              position: "absolute",
              width: 150,
              height: 96,
              left: 0,
              top: 0,
            }}
          >
            {/* Screen */}
            <div
              className="macbook-screen mb-anim-lid-screen"
              style={{
                width: 150,
                height: 96,
                position: "absolute",
                left: 0,
                bottom: 0,
                borderRadius: 7,
                background: "#4a0d13",
                backgroundImage:
                  "linear-gradient(45deg, rgba(0,0,0,0.42) 0%, rgba(239,68,68,0.14) 100%)",
                backgroundPosition: "left bottom",
                backgroundSize: "300px 300px",
                boxShadow: "inset 0 3px 7px rgba(248,113,113,0.35)",
              }}
            >
              <div
                className="macbook-screen-face-one"
                style={{
                  width: 150,
                  height: 96,
                  position: "absolute",
                  left: 0,
                  bottom: 0,
                  borderRadius: 7,
                  background: "#5c1118",
                  backgroundImage:
                    "linear-gradient(45deg, rgba(0,0,0,0.3) 0%, rgba(248,113,113,0.1) 100%)",
                }}
              >
                {/* Camera */}
                <div
                  style={{
                    width: 3,
                    height: 3,
                    borderRadius: "50%",
                    background: "#0a0203",
                    position: "absolute",
                    left: "50%",
                    top: 4,
                    marginLeft: -1.5,
                  }}
                />

                {/* Display */}
                <div
                  style={{
                    width: 130,
                    height: 74,
                    margin: 10,
                    background: "#070203",
                    borderRadius: 2,
                    position: "relative",
                    boxShadow: "inset 0 0 3px rgba(0,0,0,1)",
                    overflow: "hidden",
                  }}
                >
                  <div
                    className="mb-anim-screen-shade"
                    style={{
                      position: "absolute",
                      left: 0,
                      top: 0,
                      width: 130,
                      height: 74,
                      backgroundImage:
                        "linear-gradient(-135deg, rgba(255,255,255,0) 0%, rgba(248,113,113,0.12) 47%, rgba(255,255,255,0) 48%)",
                      backgroundSize: "300px 200px",
                      backgroundPosition: "0px 0px",
                    }}
                  />

                  <div className="absolute inset-0 flex flex-col items-center justify-center gap-1 px-2 text-center">
                    <span className="pl-logo text-[14px] font-extrabold tracking-tight leading-none">
                      REDLOOP
                    </span>
                    <span className="font-mono text-[5.5px] text-red-300/75 tracking-wider uppercase truncate max-w-full">
                      {screenLabel}
                    </span>
                  </div>
                </div>

                <span
                  style={{
                    position: "absolute",
                    top: 85,
                    left: 55,
                    fontSize: 5.5,
                    color: "#fca5a5",
                    opacity: 0.65,
                    letterSpacing: "0.08em",
                  }}
                >
                  REDLOOP AIR
                </span>
              </div>
            </div>

            {/* Body */}
            <div
              className="macbook-body mb-anim-lid-macbody"
              style={{
                width: 150,
                height: 96,
                position: "absolute",
                left: 0,
                bottom: 0,
                borderRadius: 7,
                background: "#450a10",
                backgroundImage:
                  "linear-gradient(45deg, rgba(0,0,0,0.35) 0%, rgba(248,113,113,0.12) 100%)",
              }}
            >
              <div
                className="macbook-body-face-one mb-anim-lid-keyboard-area"
                style={{
                  width: 150,
                  height: 96,
                  position: "absolute",
                  left: 0,
                  bottom: 0,
                  borderRadius: 7,
                  background: "#5c1118",
                  backgroundImage:
                    "linear-gradient(30deg, rgba(0,0,0,0.35) 0%, rgba(0,0,0,0) 100%)",
                }}
              >
                {/* Trackpad */}
                <div
                  style={{
                    width: 40,
                    height: 31,
                    position: "absolute",
                    left: "50%",
                    top: "50%",
                    borderRadius: 4,
                    marginTop: -44,
                    marginLeft: -18,
                    background: "#3b090e",
                    boxShadow: "inset 0 0 3px #1f0508",
                  }}
                />

                {/* Keyboard */}
                <div
                  className="macbook-keyboard"
                  style={{
                    width: 130,
                    height: 45,
                    position: "absolute",
                    left: 7,
                    top: 41,
                    borderRadius: 4,
                    background: "#3b090e",
                    boxShadow: "inset 0 0 3px #1a0406",
                    paddingLeft: 2,
                    overflow: "hidden",
                  }}
                >
                  {Array.from({ length: KEY_COUNT }).map((_, i) => (
                    <div
                      key={`k-${i}`}
                      className="macbook-key mb-anim-keys"
                      style={{
                        width: 6,
                        height: 6,
                        background: "#180507",
                        float: "left",
                        margin: 1,
                        borderRadius: 2,
                      }}
                    />
                  ))}
                  <div
                    className="macbook-key mb-anim-keys"
                    style={{
                      width: 45,
                      height: 6,
                      background: "#180507",
                      float: "left",
                      margin: 1,
                      borderRadius: 2,
                    }}
                  />
                  {Array.from({ length: FKEY_COUNT }).map((_, i) => (
                    <div
                      key={`f-${i}`}
                      className="macbook-key mb-anim-keys"
                      style={{
                        width: 6,
                        height: 3,
                        background: "#180507",
                        float: "left",
                        margin: 1,
                        borderRadius: 2,
                      }}
                    />
                  ))}
                </div>
              </div>

              {/* Corner screws */}
              {[
                { left: 20, top: 20 },
                { right: 20, top: 20 },
                { right: 20, bottom: 20 },
                { left: 20, bottom: 20 },
              ].map((pos, i) => (
                <div
                  key={i}
                  style={{
                    width: 5,
                    height: 5,
                    background: "#1c0407",
                    borderRadius: "50%",
                    position: "absolute",
                    ...pos,
                  }}
                />
              ))}
            </div>
          </div>

          {/* Crimson Shadow */}
          <div
            className="macbook-shadow mb-anim-shadow"
            style={{
              position: "absolute",
              width: 60,
              height: 0,
              left: 45,
              top: 135,
            }}
          />
        </div>
      </div>
    </div>
  );
}

export function HomeShowcase({
  onSelectView,
}: {
  onSelectView: (view: AppView) => void;
}) {
  const [selectedId, setSelectedId] = useState<ModuleId>("arena");
  const activeModule =
    MODULES.find((m) => m.id === selectedId) ?? MODULES[0];

  return (
    <div className="w-full space-y-14 pb-12">
      {/* Main 3-Part Composition: Left Brand + Vertical Tabs | Middle Red 3D Laptop | Right Module Brief */}
      <section className="pl-fade-rise pt-4 md:pt-8 pb-10 border-b border-zinc-800/70 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-6 items-center">
        {/* LEFT: Big REDLOOP + Ethereal Quote + Instruction + 4 Vertical Tab Boxes */}
        <div className="lg:col-span-4 space-y-5">
          <div className="space-y-2">
            <h1 className="text-5xl md:text-6xl font-extrabold tracking-tight leading-none">
              <span className="pl-logo">REDLOOP</span>
            </h1>

            <p className="text-xs italic text-zinc-400/90 leading-relaxed">
              &ldquo;In the quiet between signal and shadow, every trace remembers.&rdquo;
            </p>

            <p className="text-xs text-zinc-500 leading-relaxed pt-1">
              Select a vertical workspace tab below to inspect its workflow or
              launch directly into execution.
            </p>
          </div>

          {/* 4 Vertically Aligned Tab Boxes */}
          <div className="flex flex-col gap-2.5 pt-1" role="tablist" aria-label="RedLoop modules">
            {MODULES.map((m) => {
              const active = selectedId === m.id;
              return (
                <div
                  key={m.id}
                  onMouseEnter={() => setSelectedId(m.id)}
                  className={[
                    "group w-full rounded-lg border transition-all flex items-center justify-between gap-2",
                    active
                      ? "border-red-500/80 bg-red-500/[0.09] shadow-[0_0_24px_-8px_rgba(239,68,68,0.55)]"
                      : "border-zinc-800/90 bg-zinc-950/60 hover:border-zinc-600",
                  ].join(" ")}
                >
                  <button
                    role="tab"
                    aria-selected={active}
                    onClick={() => setSelectedId(m.id)}
                    className="flex-1 px-3.5 py-2.5 text-left flex items-center gap-3 min-w-0"
                  >
                    <span
                      className={`font-mono text-xs font-semibold ${
                        active ? "text-red-400" : "text-zinc-600"
                      }`}
                    >
                      {m.num}
                    </span>
                    <div className="min-w-0">
                      <div
                        className={`text-sm font-semibold truncate ${
                          active ? "text-white" : "text-zinc-200"
                        }`}
                      >
                        {m.name}
                      </div>
                      <div className="text-[11px] text-zinc-500 truncate">
                        {m.subtitle}
                      </div>
                    </div>
                  </button>

                  <button
                    onClick={() => onSelectView(m.id)}
                    className={`pr-3.5 py-2.5 font-mono text-xs flex-shrink-0 transition-transform group-hover:translate-x-0.5 ${
                      active ? "text-red-300" : "text-zinc-500 hover:text-zinc-200"
                    }`}
                    title={`Open ${m.name}`}
                  >
                    Open →
                  </button>
                </div>
              );
            })}
          </div>
        </div>

        {/* MIDDLE: Animated Red 3D Laptop */}
        <div className="lg:col-span-4 flex flex-col items-center justify-center">
          <RedMacBook3D screenLabel={activeModule.screenTag} />
        </div>

        {/* RIGHT: Clean Classic Detail View for Selected Tab */}
        <div
          key={activeModule.id}
          className="lg:col-span-4 pl-fade-rise space-y-5 lg:pl-4 lg:border-l lg:border-zinc-800/70"
        >
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-widest text-zinc-500">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  activeModule.live
                    ? "bg-emerald-400"
                    : "bg-red-400 animate-pulse"
                }`}
              />
              <span>
                {activeModule.num} ·{" "}
                {activeModule.live ? "Active Module" : "Under Construction"}
              </span>
            </div>

            <h2 className="text-2xl font-semibold text-white tracking-tight">
              {activeModule.name}
            </h2>
            <div className="text-xs font-mono text-red-400">
              {activeModule.subtitle}
            </div>
          </div>

          <p className="text-sm text-zinc-300 leading-relaxed">
            {activeModule.description}
          </p>

          <ul className="space-y-1.5 text-xs font-mono text-zinc-400">
            {activeModule.highlights.map((h) => (
              <li key={h}>— {h}</li>
            ))}
          </ul>

          <div className="pt-2">
            <button
              onClick={() => onSelectView(activeModule.id)}
              className="px-6 py-2.5 rounded-full text-xs md:text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_28px_-6px_rgba(239,68,68,0.85)] transition-all"
            >
              {activeModule.cta}
            </button>
          </div>
        </div>
      </section>

      {/* Classic 3-Column Security Lifecycle Strip */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-10">
        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
            01 · Pre-Release Hardening
          </div>
          <h3 className="text-base font-semibold text-zinc-100">
            Code, CVEs &amp; Posture
          </h3>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Audit source patterns, query OSV.dev advisories, probe HTTP
            headers, and export SARIF 2.1.0, CycloneDX SBOM &amp; OpenVEX via
            Red-Shield.
          </p>
        </div>

        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
            02 · Live Adversarial Loop
          </div>
          <h3 className="text-base font-semibold text-zinc-100">
            Attack &amp; Sigma Verification
          </h3>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Launch autonomous Red exploits against a sandboxed target while Blue
            writes Sigma YAML rules graded on 200 benign logs in Red-Arena.
          </p>
        </div>

        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
            03 · Post-Incident Forensics
          </div>
          <h3 className="text-base font-semibold text-zinc-100">
            Timelines, MITRE &amp; RAG
          </h3>
          <p className="text-sm text-zinc-400 leading-relaxed">
            Verify artifacts with SHA-256 hashing, correlate multi-stage attack
            chains, inspect IOCs, and query evidence in Red-Eye.
          </p>
        </div>
      </section>

      {/* Minimal Footer */}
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
