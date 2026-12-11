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
};

export const SHOWCASE_MODULES: ShowcaseModule[] = [
  {
    id: "arena",
    num: "01",
    kaliCategory: "Purple-Team Sim",
    name: "Red-Arena",
    subtitle: "Attack & Sigma Sim",
    live: true,
  },
  {
    id: "shield",
    num: "02",
    kaliCategory: "Vulnerability Analysis",
    name: "Red-Shield",
    subtitle: "SAST · OSV · HTTP · GitHub",
    live: true,
  },
  {
    id: "eye",
    num: "03",
    kaliCategory: "Digital Forensics",
    name: "Red-Eye",
    subtitle: "Logs · PCAPNG · IOCs",
    live: true,
  },
  {
    id: "gold",
    num: "04",
    kaliCategory: "Boundary Intel",
    name: "Red-Gold",
    subtitle: "SYNTRIX · GHOSTTRACE",
    live: true,
  },
  {
    id: "gpt",
    num: "05",
    kaliCategory: "AI Assistant",
    name: "Red-GPT",
    subtitle: "Under Construction",
    live: false,
  },
];

function ShortcutIcon({ id }: { id: ModuleId | "tools" }) {
  const cls = "w-5 h-5 text-red-400 group-hover:text-red-300 transition-colors";
  if (id === "arena") {
    return (
      <svg className={cls} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <circle cx="12" cy="12" r="9" />
        <circle cx="12" cy="12" r="3" />
        <path d="M12 3v3M12 18v3M3 12h3M18 12h3" />
      </svg>
    );
  }
  if (id === "shield") {
    return (
      <svg className={cls} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M12 3l7 3v6c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-3z" />
        <path d="M9.5 12l2 2 3.5-4" />
      </svg>
    );
  }
  if (id === "eye") {
    return (
      <svg className={cls} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M2 12s3.8-6 10-6 10 6 10 6-3.8 6-10 6-10-6-10-6z" />
        <circle cx="12" cy="12" r="2.8" />
      </svg>
    );
  }
  if (id === "gold") {
    return (
      <svg className={cls} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <circle cx="6" cy="12" r="2.5" />
        <circle cx="18" cy="6" r="2.5" />
        <circle cx="18" cy="18" r="2.5" />
        <path d="M8.3 10.9L15.7 7.1M8.3 13.1l7.4 3.8" />
      </svg>
    );
  }
  if (id === "gpt") {
    return (
      <svg className={cls} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" />
      </svg>
    );
  }
  return (
    <svg className={cls} viewBox="0 0 24 24" fill="currentColor">
      <circle cx="6" cy="6" r="1.7" />
      <circle cx="12" cy="6" r="1.7" />
      <circle cx="18" cy="6" r="1.7" />
      <circle cx="6" cy="12" r="1.7" />
      <circle cx="12" cy="12" r="1.7" />
      <circle cx="18" cy="12" r="1.7" />
      <circle cx="6" cy="18" r="1.7" />
      <circle cx="12" cy="18" r="1.7" />
      <circle cx="18" cy="18" r="1.7" />
    </svg>
  );
}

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
    <div className="min-h-[calc(100vh-112px)] flex flex-col justify-between pl-fade-rise">
      {/* Top-right Chrome New Tab subtle links */}
      <div className="flex items-center justify-end gap-4 pt-1 text-xs text-zinc-400">
        <button
          type="button"
          onClick={() => onSelectView("shield")}
          className="hover:text-white hover:underline transition-colors"
        >
          Shield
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
          Boundaries
        </button>
        <button
          type="button"
          onClick={onOpenTools}
          title="All RedLoop Tools"
          className="p-1.5 rounded-full hover:bg-zinc-800/70 text-zinc-300 transition-colors"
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

      {/* Centered Minimal Google-Style Search Focus */}
      <div className="w-full max-w-[590px] mx-auto flex flex-col items-center gap-7 -mt-10 px-2">
        <h1 className="text-5xl md:text-[68px] font-semibold tracking-tight select-none pl-logo leading-none">
          RedLoop
        </h1>

        <form onSubmit={submitHeroSearch} className="w-full">
          <div className="flex items-center h-12 rounded-full border border-zinc-700/80 bg-zinc-900/75 hover:bg-zinc-900/95 hover:border-red-500/40 focus-within:bg-zinc-900 focus-within:border-red-500/70 shadow-[0_6px_28px_-8px_rgba(0,0,0,0.85)] px-4 gap-3 transition-all">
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
              placeholder="Search cybersecurity tools, CVEs, IPs, tech, or enter a URL"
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

        {/* Minimal Chrome Circular Shortcuts Row */}
        <div className="flex flex-wrap items-start justify-center gap-3 md:gap-5 pt-1">
          {SHOWCASE_MODULES.map((m) => (
            <button
              key={m.id}
              type="button"
              onClick={() => onSelectView(m.id)}
              className="group w-[74px] py-2 rounded-xl hover:bg-white/[0.04] flex flex-col items-center gap-2 transition-colors"
            >
              <span className="w-12 h-12 rounded-full bg-zinc-900/85 border border-zinc-800 group-hover:border-red-500/60 group-hover:bg-red-950/35 flex items-center justify-center transition-all shadow-sm">
                <ShortcutIcon id={m.id} />
              </span>
              <span className="text-[11px] text-zinc-300 group-hover:text-white truncate max-w-full">
                {m.name}
              </span>
            </button>
          ))}

          <button
            type="button"
            onClick={onOpenTools}
            className="group w-[74px] py-2 rounded-xl hover:bg-white/[0.04] flex flex-col items-center gap-2 transition-colors"
          >
            <span className="w-12 h-12 rounded-full bg-zinc-900/85 border border-zinc-800 group-hover:border-red-500/60 group-hover:bg-red-950/35 flex items-center justify-center transition-all shadow-sm">
              <ShortcutIcon id="tools" />
            </span>
            <span className="text-[11px] text-zinc-300 group-hover:text-white truncate max-w-full">
              All Tools
            </span>
          </button>
        </div>
      </div>

      {/* Minimal Google-style quiet footer */}
      <footer className="pb-1 flex flex-wrap items-center justify-between gap-3 text-[11px] text-zinc-500">
        <span>RedLoop Browser · Cyber, Tools &amp; Tech</span>
        <div className="flex items-center gap-4">
          <span>SSRF Guard On</span>
          <a
            href="https://github.com/DHANANJAY-2006/RedLoop"
            className="hover:text-zinc-300 transition-colors"
          >
            GitHub
          </a>
        </div>
      </footer>
    </div>
  );
}
