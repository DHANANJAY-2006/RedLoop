"use client";

import { FormEvent, useRef, useState } from "react";
import { API_BASE } from "@/lib/useCampaign";
import { clearFindingsContext, useFindingsContext } from "@/lib/findingsStore";
import type { AppView } from "./HomeShowcase";

type CopilotMessage = {
  id: string;
  role: "user" | "assistant";
  text: string;
  mode?: string;
  modulesUsed?: string[];
  priorities?: {
    severity: string;
    source: string;
    title: string;
    action: string;
  }[];
};

const QUICK_PROMPTS = [
  "Summarize my findings across all active RedLoop tools in plain English.",
  "What should I fix first based on exploitability and impact?",
  "Explain the security posture of my currently open browser tab.",
  "Create a step-by-step developer remediation checklist.",
];

const SEV_BADGE: Record<string, string> = {
  critical: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  high: "border-red-500/50 bg-red-500/15 text-red-300",
  medium: "border-amber-500/50 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  info: "border-zinc-700 bg-zinc-800/70 text-zinc-300",
};

export function SecurityCopilot({
  onNavigate,
}: {
  onNavigate: (view: AppView) => void;
}) {
  const ctx = useFindingsContext();
  const msgSeq = useRef(1);
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const [question, setQuestion] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const activeSources = [
    ctx.activePage?.url ? { label: `Live Tab (${ctx.activePage.grade})`, view: "home" as AppView } : null,
    ctx.scanner ? { label: `AppSec Scanner (${ctx.scanner.findings.length})`, view: "shield" as AppView } : null,
    ctx.forensics ? { label: `Forensics Lab (${ctx.forensics.mitre.length} MITRE)`, view: "eye" as AppView } : null,
    ctx.traffic ? { label: `Traffic Analyzer (${ctx.traffic.scorecard.score}/100)`, view: "gold" as AppView } : null,
    ctx.detection ? { label: `Detection Lab`, view: "arena" as AppView } : null,
  ].filter(Boolean) as { label: string; view: AppView }[];

  const ask = async (rawQuestion: string) => {
    const q = rawQuestion.trim();
    if (!q || loading) return;

    const userMsg: CopilotMessage = {
      id: `u-${msgSeq.current++}`,
      role: "user",
      text: q,
    };
    setMessages((prev) => [...prev, userMsg]);
    setQuestion("");
    setLoading(true);
    setError(null);

    try {
      const res = await fetch(`${API_BASE}/api/copilot/ask`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: q,
          context: {
            scanner: ctx.scanner,
            forensics: ctx.forensics,
            traffic: ctx.traffic,
            detection: ctx.detection,
            activePage: ctx.activePage,
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.detail ?? `Copilot error (${res.status})`);
        return;
      }
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${msgSeq.current++}`,
          role: "assistant",
          text: String(data.answer ?? ""),
          mode: data.mode,
          modulesUsed: data.modulesUsed ?? [],
          priorities: data.priorities ?? [],
        },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reach Security Copilot backend.");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    ask(question);
  };

  return (
    <div className="w-full max-w-5xl mx-auto space-y-4 pb-10 pl-fade-rise">
      {/* Header */}
      <section className="rounded-xl border border-zinc-800/90 bg-zinc-950/75 p-5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="space-y-1">
          <div className="inline-flex items-center gap-2 rounded-full border border-red-500/40 bg-red-500/10 px-2.5 py-0.5 text-[10px] font-mono uppercase tracking-widest text-red-300">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
            05 · Security Copilot (Live)
          </div>
          <h1 className="text-xl md:text-2xl font-semibold text-zinc-100 tracking-tight">
            Cross-Module Findings &amp; Remediation Assistant
          </h1>
          <p className="text-xs md:text-sm text-zinc-400">
            Reads findings from AppSec Scanner, Forensics Lab, Traffic Analyzer, Detection Lab, and live browser headers to explain risks in plain English.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {activeSources.length > 0 && (
            <button
              type="button"
              onClick={clearFindingsContext}
              className="px-3 py-1.5 rounded-full border border-zinc-700 text-[11px] font-mono text-zinc-400 hover:text-zinc-100 hover:border-zinc-500 transition-colors"
            >
              Clear Context
            </button>
          )}
        </div>
      </section>

      {/* Active Workspace Context Pills */}
      <section className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3.5 flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 mr-1">
          Connected Evidence:
        </span>
        {activeSources.length === 0 ? (
          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
            <span>None loaded yet — run a scan in</span>
            <button
              type="button"
              onClick={() => onNavigate("shield")}
              className="text-red-400 hover:underline font-mono"
            >
              AppSec Scanner
            </button>
            <span>·</span>
            <button
              type="button"
              onClick={() => onNavigate("eye")}
              className="text-red-400 hover:underline font-mono"
            >
              Forensics Lab
            </button>
            <span>·</span>
            <button
              type="button"
              onClick={() => onNavigate("gold")}
              className="text-red-400 hover:underline font-mono"
            >
              Traffic Analyzer
            </button>
          </div>
        ) : (
          activeSources.map((src) => (
            <button
              key={src.label}
              type="button"
              onClick={() => onNavigate(src.view)}
              className="px-2.5 py-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 text-[11px] font-mono text-emerald-300 hover:bg-emerald-500/20 transition-colors"
            >
              ● {src.label}
            </button>
          ))
        )}
      </section>

      {/* Quick Prompts */}
      <div className="flex flex-wrap gap-2">
        {QUICK_PROMPTS.map((p) => (
          <button
            key={p}
            type="button"
            disabled={loading}
            onClick={() => ask(p)}
            className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900/60 hover:border-red-500/40 hover:bg-red-500/10 text-xs text-zinc-300 transition-colors text-left"
          >
            {p}
          </button>
        ))}
      </div>

      {/* Conversation Transcript */}
      <section className="rounded-xl border border-zinc-800/90 bg-zinc-950/75 p-4 space-y-4 min-h-[300px] max-h-[520px] overflow-y-auto">
        {messages.length === 0 ? (
          <div className="h-56 flex flex-col items-center justify-center text-center space-y-2 text-zinc-500 text-xs">
            <div className="font-mono uppercase tracking-wider text-zinc-400">
              Ready to analyze your security workspace
            </div>
            <p className="max-w-md text-zinc-500">
              Click a prompt above or ask a question below. Works completely offline with RedLoop&apos;s cross-module reasoner, or automatically upgrades when Claude / Gemini keys are configured in `.env`.
            </p>
          </div>
        ) : (
          messages.map((m) => (
            <div
              key={m.id}
              className={`rounded-xl border p-4 space-y-3 ${
                m.role === "user"
                  ? "border-red-500/40 bg-red-500/10 text-red-100 ml-10"
                  : "border-zinc-800 bg-zinc-900/70 text-zinc-200 mr-6"
              }`}
            >
              <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                <span>{m.role === "user" ? "Analyst" : "Security Copilot"}</span>
                {m.mode && (
                  <span className="px-2 py-0.5 rounded bg-zinc-800 text-zinc-400">
                    engine: {m.mode}
                  </span>
                )}
              </div>

              <div className="text-xs md:text-sm whitespace-pre-wrap leading-relaxed font-sans">
                {m.text}
              </div>

              {m.priorities && m.priorities.length > 0 && (
                <div className="pt-2 border-t border-zinc-800/80 grid grid-cols-1 md:grid-cols-2 gap-2">
                  {m.priorities.map((pr, idx) => (
                    <div
                      key={`${pr.title}-${idx}`}
                      className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-2.5 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`px-1.5 py-0.5 rounded border text-[9px] font-mono uppercase ${
                            SEV_BADGE[pr.severity] ?? SEV_BADGE.info
                          }`}
                        >
                          {pr.severity}
                        </span>
                        <span className="text-[10px] font-mono text-zinc-500">{pr.source}</span>
                      </div>
                      <div className="text-xs font-medium text-zinc-100">{pr.title}</div>
                      <div className="text-[11px] text-zinc-400">{pr.action}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))
        )}

        {loading && (
          <div className="text-xs font-mono text-zinc-400 animate-pulse px-2">
            Analyzing workspace findings...
          </div>
        )}
      </section>

      {error && (
        <div className="rounded-lg border border-rose-900 bg-rose-950/40 px-3 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Input Form */}
      <form onSubmit={handleSubmit} className="flex gap-2">
        <input
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask Security Copilot about your findings, CVEs, headers, or fixes..."
          className="flex-1 h-11 rounded-xl border border-zinc-800 bg-zinc-950/90 px-4 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500/70"
        />
        <button
          type="submit"
          disabled={loading || !question.trim()}
          className="px-5 h-11 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-45 text-xs font-semibold text-white shadow-[0_0_24px_-8px_rgba(239,68,68,0.8)] transition-all"
        >
          Ask Copilot →
        </button>
      </form>
    </div>
  );
}
