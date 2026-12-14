"use client";

import { FormEvent, useState } from "react";

export type AppView = "home" | "arena" | "shield" | "eye" | "gold" | "inspector" | "gpt";
type ModuleId = Exclude<AppView, "home">;

export type ShowcaseModule = {
  id: ModuleId;
  num: string;
  kaliCategory: string;
  name: string;
  subtitle: string;
  live: boolean;
};

export const SHOWCASE_MODULES: ShowcaseModule[] = [
  {
    id: "arena",
    num: "01",
    kaliCategory: "Purple-Team Sim",
    name: "Detection Lab",
    subtitle: "Attack & Sigma Sim",
    live: true,
  },
  {
    id: "shield",
    num: "02",
    kaliCategory: "Vulnerability Analysis",
    name: "AppSec Scanner",
    subtitle: "SAST · OSV · HTTP · GitHub",
    live: true,
  },
  {
    id: "eye",
    num: "03",
    kaliCategory: "Digital Forensics",
    name: "Forensics Lab",
    subtitle: "Logs · PCAPNG · IOCs",
    live: true,
  },
  {
    id: "gold",
    num: "04",
    kaliCategory: "Boundary Intel",
    name: "Traffic Analyzer",
    subtitle: "Live Capture · Workflows · Matrix",
    live: true,
  },
  {
    id: "inspector",
    num: "05",
    kaliCategory: "Web Proxy & Inspector",
    name: "Web Inspector",
    subtitle: "HTTP History · Repeater · Decoder · Comparer",
    live: true,
  },
  {
    id: "gpt",
    num: "06",
    kaliCategory: "AI Assistant",
    name: "Security Copilot",
    subtitle: "Cross-Module Explainer",
    live: true,
  },
];

export function HomeShowcase({
  onSelectView,
  onSearch,
  onOpenTools,
}: {
  onSelectView: (
    view: AppView,
    opts?: { subMode?: string | null; target?: string },
  ) => void;
  onSearch?: (query: string) => void;
  onOpenTools?: () => void;
}) {
  const [heroQuery, setHeroQuery] = useState("");

  const submitHeroSearch = (e: FormEvent) => {
    e.preventDefault();
    if (heroQuery.trim() && onSearch) {
      onSearch(heroQuery.trim());
    }
  };

  return (
    <div className="min-h-[calc(100vh-104px)] w-full flex flex-col justify-between pl-fade-rise">
      {/* Top-right Chrome New Tab links flush right */}
      <div className="w-full flex items-center justify-end gap-5 pt-1 text-xs text-zinc-300">
        <button
          type="button"
          onClick={() => onSelectView("arena")}
          className="hover:text-white hover:underline transition-colors"
        >
          Detection Lab
        </button>
        <button
          type="button"
          onClick={() => onSelectView("shield")}
          className="hover:text-white hover:underline transition-colors"
        >
          Scanner
        </button>
        <button
          type="button"
          onClick={() => onSelectView("eye")}
          className="hover:text-white hover:underline transition-colors"
        >
          Forensics
        </button>
        <button
          type="button"
          onClick={() => onSelectView("gold")}
          className="hover:text-white hover:underline transition-colors"
        >
          Traffic
        </button>
        <button
          type="button"
          onClick={() => onSelectView("inspector")}
          className="hover:text-white hover:underline transition-colors"
        >
          Inspector
        </button>
        <button
          type="button"
          onClick={() => onSelectView("gpt")}
          className="hover:text-white hover:underline transition-colors"
        >
          Copilot
        </button>
        <button
          type="button"
          onClick={onOpenTools}
          title="All RedLoop Tools"
          className="p-1.5 rounded-full hover:bg-white/[0.08] text-zinc-300 transition-colors"
        >
          <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
            <circle cx="5" cy="5" r="2" />
            <circle cx="12" cy="5" r="2" />
            <circle cx="19" cy="5" r="2" />
            <circle cx="5" cy="12" r="2" />
            <circle cx="12" cy="12" r="2" />
            <circle cx="19" cy="12" r="2" />
            <circle cx="5" cy="19" r="2" />
            <circle cx="12" cy="19" r="2" />
            <circle cx="19" cy="19" r="2" />
          </svg>
        </button>
      </div>

      {/* Centered Minimal Google Focus (Clean Wordmark + Search Pill Only) */}
      <div className="my-auto pb-16 w-full max-w-[584px] mx-auto flex flex-col items-center gap-7 px-2">
        <h1 className="text-5xl md:text-[74px] font-semibold tracking-tight select-none pl-logo leading-none">
          RedLoop
        </h1>

        <form onSubmit={submitHeroSearch} className="w-full">
          <div className="flex items-center h-12 rounded-full border border-zinc-700/75 bg-zinc-900/75 hover:bg-zinc-900/95 hover:border-red-500/45 focus-within:bg-zinc-900 focus-within:border-red-500/75 focus-within:shadow-[0_0_32px_-8px_rgba(239,68,68,0.5)] shadow-[0_8px_30px_-10px_rgba(0,0,0,0.85)] px-4 gap-3 transition-all">
            <svg
              className="w-4 h-4 text-zinc-400 flex-shrink-0"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <circle cx="11" cy="11" r="7" />
              <path d="M21 21l-4.35-4.35" />
            </svg>

            <input
              value={heroQuery}
              onChange={(e) => setHeroQuery(e.target.value)}
              placeholder="Search the web, CVE, IP, or enter a URL"
              className="flex-1 bg-transparent text-sm text-zinc-100 placeholder:text-zinc-400 focus:outline-none min-w-0"
            />

            {heroQuery ? (
              <button
                type="button"
                onClick={() => setHeroQuery("")}
                className="text-zinc-400 hover:text-zinc-100 text-sm px-1"
                aria-label="Clear search"
              >
                ×
              </button>
            ) : (
              <button
                type="submit"
                className="text-zinc-400 hover:text-red-400 transition-colors"
                title="Search"
              >
                <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M5 12h14M13 5l7 7-7 7" />
                </svg>
              </button>
            )}
          </div>
        </form>
      </div>

      {/* Minimal Google-style footer flush left & flush right */}
      <footer className="w-full pb-1.5 flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-400">
        <span>RedLoop Browser · Cyber, Tools &amp; Tech</span>
        <div className="flex items-center gap-5">
          <span>SSRF Guard On</span>
          <a
            href="https://github.com/DHANANJAY-2006/RedLoop"
            className="hover:text-white transition-colors"
          >
            GitHub
          </a>
        </div>
      </footer>
    </div>
  );
}
