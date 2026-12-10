"use client";

import { useState } from "react";
import { LiveConsole } from "@/components/LiveConsole";
import { RevealSection } from "@/components/RevealSection";

export default function Home() {
  const [campaignStarted, setCampaignStarted] = useState(false);

  return (
    <main className="flex flex-col">
      {/* First screen — hero strip + 4-panel console fills viewport on desktop */}
      <section className="md:h-screen flex flex-col px-4 md:px-6 pt-5 md:pt-6 pb-3 md:pb-4 mx-auto w-full max-w-7xl">
        <header className="flex-shrink-0 mb-3 md:mb-4">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <span className="inline-flex items-baseline gap-1.5 text-xs uppercase tracking-[0.22em] font-semibold">
              <span className="pl-logo">RedLoop</span>
              <span className="pl-logo-dot inline-block h-1.5 w-1.5 rounded-full bg-red-500 self-center" />
            </span>
            {campaignStarted && (
              <>
                <span className="hidden md:inline text-zinc-700">·</span>
                <h1 className="text-base md:text-lg font-semibold text-zinc-100 pl-fade-rise">
                  Continuous purple teaming, autonomous.
                </h1>
              </>
            )}
          </div>
          {campaignStarted && (
            <p className="mt-1 text-xs md:text-sm text-zinc-500 pl-fade-rise">
              A Red AI agent attacks. A Blue AI agent writes the detection rule. We grade it. Live.
            </p>
          )}
        </header>

        <div className="flex-1 min-h-0">
          <LiveConsole onStart={() => setCampaignStarted(true)} />
        </div>
      </section>

      {/* Below the fold — fades in as you scroll */}
      <section className="px-4 md:px-6 py-8 md:py-12 mx-auto w-full max-w-4xl border-t border-zinc-900">
        <RevealSection title="How it works">
          <ol className="space-y-3">
            <li>
              <span className="text-rose-400 font-semibold">Red</span> — an
              agent picks an attack technique and fires HTTP requests at a toy
              vulnerable app via a single sandboxed tool. No shell, no outbound
              internet.
            </li>
            <li>
              <span className="text-amber-300 font-semibold">Target</span> —
              Every request is logged as structured JSON. Attack traffic lands
              mixed in with pre-recorded benign traffic from real-looking
              users.
            </li>
            <li>
              <span className="text-sky-400 font-semibold">Blue</span> — a
              second agent reads the mixed log stream and emits a Sigma YAML
              rule keyed on the attack signature while minimizing false
              positives.
            </li>
            <li>
              <span className="text-emerald-400 font-semibold">Verifier</span>{" "}
              — An inline Sigma evaluator runs the rule against the full run
              logs + a 200-entry benign corpus, scoring true positives, false
              positives, and time-to-detect.
            </li>
          </ol>
        </RevealSection>

        <RevealSection title="Why this matters" delay={120}>
          <p>
            Detection engineering is bottlenecked on humans. Every new attack
            technique, every shifted signature, every customer environment
            needs a rule written by someone who knows what normal looks like.
            If that loop becomes continuous and automated — attack, detect,
            verify, adapt — defense finally keeps pace with AI-driven offense.
          </p>
          <p className="mt-3">
            RedLoop is a toy version of that loop, end-to-end, in one click.
          </p>
        </RevealSection>

        <footer className="mt-10 pt-5 flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-500">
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
            <span>Demo only — logs, corpus, and target are synthetic.</span>
          </div>
        </footer>
      </section>
    </main>
  );
}
