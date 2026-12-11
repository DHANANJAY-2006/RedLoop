"use client";

import { FormEvent, useState } from "react";

export type AppView = "home" | "arena" | "shield" | "eye" | "gold" | "gpt";
type ModuleId = Exclude<AppView, "home">;

export type ShowcaseModule = {
  id: ModuleId;
  num: string;
  kaliCategory: string;
  name: string;
  subtitle: string;
  live: boolean;
  description: string;
  subTools: { label: string; subMode?: string }[];
  cta: string;
};

export const SHOWCASE_MODULES: ShowcaseModule[] = [
  {
    id: "arena",
    num: "01",
    kaliCategory: "Purple-Team Sim",
    name: "Red-Arena",
    subtitle: "Autonomous Attack & Sigma Grading",
    live: true,
    description:
      "Red AI probes a sandboxed web target while Blue AI writes Sigma YAML detection rules verified live against 200 benign traffic logs.",
    subTools: [
      { label: "SQL Injection" },
      { label: "Path Traversal" },
      { label: "Brute Force" },
    ],
    cta: "Open Red-Arena →",
  },
  {
    id: "shield",
    num: "02",
    kaliCategory: "Vulnerability Analysis",
    name: "Red-Shield",
    subtitle: "SAST · OSV CVEs · Live HTTP · GitHub CI",
    live: true,
    description:
      "Scans multi-file code, matches dependencies against live OSV.dev CVEs, audits HTTPS/TLS/CORS/cookies, and inspects GitHub Actions posture.",
    subTools: [
      { label: "Code Audit", subMode: "code" },
      { label: "Dependencies", subMode: "dependencies" },
      { label: "Live Probe", subMode: "url" },
      { label: "GitHub Audit", subMode: "github" },
    ],
    cta: "Open Red-Shield →",
  },
  {
    id: "eye",
    num: "03",
    kaliCategory: "Digital Forensics (DFIR)",
    name: "Red-Eye",
    subtitle: "Custody · MITRE · PCAPNG · Threat IOCs",
    live: true,
    description:
      "Ingests LOG, JSON, CSV, .REG, XML, .PCAP & .PCAPNG artifacts with SHA-256 hashing, 21 MITRE rules, Shodan InternetDB & MalwareBazaar.",
    subTools: [
      { label: "Timeline & Custody" },
      { label: "MITRE & Chains" },
      { label: "Threat IOCs" },
    ],
    cta: "Open Red-Eye →",
  },
  {
    id: "gold",
    num: "04",
    kaliCategory: "Web Trust & Boundaries",
    name: "Red-Gold",
    subtitle: "URL Crawl · SYNTRIX · GHOSTTRACE",
    live: true,
    description:
      "Crawls live public URLs or sanitizes HAR/Nginx traces, learns SYNTRIX workflows, maps Role × URL permissions, and scores trust boundaries.",
    subTools: [
      { label: "Live URL Crawl", subMode: "url" },
      { label: "HAR / Access Log", subMode: "trace" },
    ],
    cta: "Open Red-Gold →",
  },
  {
    id: "gpt",
    num: "05",
    kaliCategory: "AI Security Assistant",
    name: "Red-GPT",
    subtitle: "Conversational Detection Copilot",
    live: false,
    description:
      "Upcoming built-in security copilot designed to explain findings, tune Sigma rules, and guide remediation across RedLoop workspaces.",
    subTools: [{ label: "Under Construction" }],
    cta: "View Status →",
  },
];

const QUICK_SEARCH_CHIPS = [
  "1.1.1.1",
  "GHSA-29mw-wpgm-hmr9",
  "pallets/flask",
  "https://example.com",
  "SQL Injection",
  "MITRE ATT&CK",
  "PCAPNG",
];

export function HomeShowcase({
  onSelectView,
  onSearch,
}: {
  onSelectView: (
    view: AppView,
    opts?: { subMode?: string | null; target?: string },
  ) => void;
  onSearch?: (query: string) => void;
}) {
  const [heroQuery, setHeroQuery] = useState("");

  const submitHeroSearch = (e: FormEvent) => {
    e.preventDefault();
    if (heroQuery.trim() && onSearch) {
      onSearch(heroQuery.trim());
    }
  };

  return (
    <div className="w-full py-5 md:py-7 space-y-10 pl-fade-rise">
      {/* Centered Cyber Browser Start Hero (No Laptop) */}
      <section className="max-w-3xl mx-auto text-center space-y-5">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-red-500/40 bg-red-950/40 font-mono text-[10px] uppercase tracking-[0.22em] text-red-300">
          <span className="h-1.5 w-1.5 rounded-full bg-red-500 animate-pulse" />
          RedLoop SecBrowser · Kali-Red Tactical Environment
        </div>

        <div className="space-y-2">
          <h1 className="text-4xl md:text-6xl font-bold tracking-[0.14em] pl-logo select-none">
            REDLOOP
          </h1>
          <p className="text-xs md:text-sm italic text-zinc-400">
            &ldquo;In the quiet between signal and shadow, every trace remembers.&rdquo;
          </p>
        </div>

        {/* Center Start-Page Browser Search Box */}
        <form onSubmit={submitHeroSearch} className="relative max-w-2xl mx-auto">
          <div className="flex items-center rounded-xl border border-red-900/60 bg-zinc-950/90 focus-within:border-red-500 shadow-[0_0_40px_-14px_rgba(239,68,68,0.55)] p-1.5 transition-all">
            <span className="pl-3 pr-2 font-mono text-xs text-red-400 select-none">
              root@redloop:~#
            </span>
            <input
              value={heroQuery}
              onChange={(e) => setHeroQuery(e.target.value)}
              placeholder="Search tools, tech, CVEs, public IPs (1.1.1.1), GitHub repos, or https:// URLs..."
              className="flex-1 bg-transparent px-2 py-2 font-mono text-xs md:text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={!heroQuery.trim()}
              className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-40 text-xs font-semibold text-white transition-colors"
            >
              Search →
            </button>
          </div>
        </form>

        {/* Quick Threat & Tech Query Pills */}
        <div className="flex flex-wrap items-center justify-center gap-1.5 text-[11px] font-mono">
          <span className="text-zinc-500 mr-1">Strict Cyber &amp; Tech Index:</span>
          {QUICK_SEARCH_CHIPS.map((chip) => (
            <button
              key={chip}
              type="button"
              onClick={() => onSearch?.(chip)}
              className="px-2.5 py-0.5 rounded border border-zinc-800/90 bg-zinc-950/75 hover:border-red-500/60 hover:text-red-200 text-zinc-400 transition-colors"
            >
              {chip}
            </button>
          ))}
        </div>
      </section>

      {/* Speed-Dial Security Tool Cards */}
      <section className="space-y-3">
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="uppercase tracking-[0.18em] text-zinc-500">
            Registered Security Modules · Speed Dial
          </span>
          <span className="text-red-400/80 hidden sm:inline">
            Use Top-Left [Tools] Dock or Click Any Card to Launch Tab
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {SHOWCASE_MODULES.map((m) => (
            <div
              key={m.id}
              className="group rounded-xl border border-zinc-800/90 bg-zinc-950/75 hover:border-red-500/70 p-4 flex flex-col justify-between gap-4 transition-all shadow-[0_0_30px_-18px_rgba(239,68,68,0.45)]"
            >
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-wider">
                  <span className="text-red-400 font-semibold">
                    {m.num} · {m.kaliCategory}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 ${
                      m.live ? "text-emerald-400" : "text-amber-300"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        m.live ? "bg-emerald-400" : "bg-amber-400 animate-pulse"
                      }`}
                    />
                    {m.live ? "READY" : "WIP"}
                  </span>
                </div>

                <div>
                  <h2 className="text-lg font-semibold text-zinc-100 group-hover:text-white">
                    {m.name}
                  </h2>
                  <div className="font-mono text-[11px] text-red-300/80">
                    {m.subtitle}
                  </div>
                </div>

                <p className="text-xs text-zinc-400 leading-relaxed">
                  {m.description}
                </p>

                <div className="flex flex-wrap gap-1.5 pt-1">
                  {m.subTools.map((st) => (
                    <button
                      key={st.label}
                      type="button"
                      onClick={() =>
                        onSelectView(m.id, { subMode: st.subMode ?? null })
                      }
                      className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900/70 hover:border-red-500/60 hover:text-red-200 font-mono text-[10px] text-zinc-300 transition-colors"
                    >
                      {st.label}
                    </button>
                  ))}
                </div>
              </div>

              <button
                type="button"
                onClick={() => onSelectView(m.id)}
                className="w-full py-2 rounded-lg border border-red-900/60 bg-red-950/30 hover:bg-red-600 hover:border-red-500 text-xs font-semibold text-red-200 hover:text-white transition-all"
              >
                {m.cta}
              </button>
            </div>
          ))}

          {/* Live Security Telemetry Card */}
          <div className="rounded-xl border border-red-950/70 bg-gradient-to-br from-red-950/25 via-zinc-950/85 to-zinc-950 p-4 flex flex-col justify-between gap-4">
            <div className="space-y-2.5">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-red-400">
                <span>06 · KERNEL TELEMETRY</span>
                <span className="text-emerald-400">ONLINE</span>
              </div>
              <h2 className="text-lg font-semibold text-zinc-100">
                Live Feeds &amp; Guardrails
              </h2>
              <ul className="space-y-1.5 font-mono text-[11px] text-zinc-400">
                <li>• OSV.dev Batch + Advisory API</li>
                <li>• Shodan InternetDB &amp; MalwareBazaar</li>
                <li>• SSRF Private-Network DNS Blocker</li>
                <li>• HAR/Nginx Token &amp; PII Sanitizer</li>
                <li>• 21 MITRE ATT&amp;CK + 17 SAST Rules</li>
              </ul>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-zinc-900/50 px-3 py-2 font-mono text-[10px] text-zinc-400">
              Shortcut: Press <span className="text-red-300">Ctrl+K</span> or{" "}
              <span className="text-red-300">/</span> anywhere to focus the upper browser Omnibox.
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="pt-6 border-t border-zinc-800/70 flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-500">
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
          <span>RedLoop SecBrowser · Authorized &amp; Educational Security Suite</span>
        </div>
      </footer>
    </div>
  );
}
