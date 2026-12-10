"use client";

import { useState } from "react";
import { AppView, HomeShowcase } from "@/components/HomeShowcase";
import { LiveConsole } from "@/components/LiveConsole";
import { RedEye } from "@/components/RedEye";
import { RedGold } from "@/components/RedGold";
import { RedGptPanel } from "@/components/RedGptPanel";
import { RedShield } from "@/components/RedShield";
import { RevealSection } from "@/components/RevealSection";

const VIEW_LABELS: Record<Exclude<AppView, "home">, string> = {
  arena: "Red-Arena · Autonomous Purple Teaming",
  shield: "Red-Shield · AppSec Posture & Evidence",
  eye: "Red-Eye · Digital Forensics",
  gold: "Red-Gold · Behavioral Model & Access Boundaries",
  gpt: "Red-GPT · Security Copilot",
};

export default function Home() {
  const [activeView, setActiveView] = useState<AppView>("home");
  const [campaignStarted, setCampaignStarted] = useState(false);

  return (
    <main className="flex flex-col">
      <section
        className={[
          "flex flex-col px-4 md:px-6 pt-5 md:pt-6 pb-3 md:pb-4 mx-auto w-full max-w-7xl",
          activeView === "arena" ? "md:h-screen" : "min-h-screen",
        ].join(" ")}
      >
        <header className="flex-shrink-0 mb-3 md:mb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <button
                onClick={() => setActiveView("home")}
                className="inline-flex items-baseline gap-1.5 text-xs uppercase tracking-[0.22em] font-semibold hover:opacity-90 transition-opacity"
              >
                <span className="pl-logo">RedLoop</span>
                <span className="pl-logo-dot inline-block h-1.5 w-1.5 rounded-full bg-red-500 self-center" />
              </button>

              {activeView !== "home" && (
                <>
                  <span className="text-zinc-700">/</span>
                  <span className="text-xs font-mono text-zinc-300">
                    {VIEW_LABELS[activeView]}
                  </span>
                </>
              )}
            </div>

            {activeView !== "home" && (
              <button
                onClick={() => setActiveView("home")}
                className="px-3 py-1 rounded-full border border-zinc-800 bg-zinc-950/70 hover:border-red-500/60 hover:text-red-200 text-[11px] font-mono text-zinc-400 transition-colors"
              >
                ← Overview
              </button>
            )}
          </div>

          {activeView === "arena" && campaignStarted && (
            <p className="mt-1 text-xs md:text-sm text-zinc-500 pl-fade-rise">
              A Red AI agent attacks. A Blue AI agent writes the detection rule. We grade it. Live.
            </p>
          )}
        </header>

        <div className="flex-1 min-h-0">
          {activeView === "home" && (
            <HomeShowcase onSelectView={setActiveView} />
          )}
          {activeView === "arena" && (
            <LiveConsole onStart={() => setCampaignStarted(true)} />
          )}
          {activeView === "shield" && <RedShield />}
          {activeView === "eye" && <RedEye />}
          {activeView === "gold" && <RedGold />}
          {activeView === "gpt" && <RedGptPanel onNavigate={setActiveView} />}
        </div>
      </section>

      {activeView === "arena" && (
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
      )}
    </main>
  );
}
