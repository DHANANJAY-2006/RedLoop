"use client";

import { useEffect, useState } from "react";
import { useCampaign } from "@/lib/useCampaign";
import { updateFindingsContext } from "@/lib/findingsStore";
import { BluePanel } from "./BluePanel";
import { PhaseIndicator } from "./PhaseIndicator";
import { RedPanel } from "./RedPanel";
import { TargetPanel } from "./TargetPanel";
import { TechniquePicker } from "./TechniquePicker";
import { Typewriter } from "./Typewriter";
import { VerifierPanel } from "./VerifierPanel";
import { Wizard } from "./Wizard";

const INTRO_LINES = [
  "Hi — welcome to RedLoop.",
  "In a moment, an AI agent will attack a vulnerable web app.",
  "Another agent will read the logs and write a detection rule that catches the attack — automatically.",
  "Pick the attack you want to see.",
];

export function LiveConsole({ onStart }: { onStart?: () => void }) {
  const { state, start, stop } = useCampaign();
  const [technique, setTechnique] = useState<string | null>(null);
  const [hasStarted, setHasStarted] = useState(false);
  const running = state.status === "running";

  useEffect(() => {
    if (state.status === "done" && state.verifier && technique) {
      updateFindingsContext({
        detection: {
          technique,
          verifier: {
            score: state.verifier.score,
            tp_rate: state.verifier.tp_rate,
            fp_rate: state.verifier.fp_rate,
          },
          updatedAt: Date.now(),
        },
      });
    }
  }, [state.status, state.verifier, technique]);

  const handleStart = () => {
    if (!technique) return;
    setHasStarted(true);
    onStart?.();
    start(technique);
  };

  if (!hasStarted) {
    return (
      <IdleLayout
        technique={technique}
        onSelect={setTechnique}
        onStart={handleStart}
      />
    );
  }

  return (
    <section className="w-full h-full flex flex-col">
      <div className="flex-shrink-0 mb-3">
        <TechniquePicker
          selected={technique ?? ""}
          onSelect={setTechnique}
          disabled={running}
        />
      </div>
      <div className="flex flex-wrap items-center gap-3 mb-3 flex-shrink-0">
        <PhaseIndicator state={state} />
        <div className="ml-auto">
          {running ? (
            <button
              onClick={stop}
              className="px-6 py-2.5 rounded-full text-sm font-semibold bg-zinc-800 hover:bg-zinc-700 text-zinc-200"
            >
              Stop
            </button>
          ) : (
            <button
              onClick={handleStart}
              disabled={!technique}
              className="px-6 py-2.5 rounded-full text-sm font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_28px_-8px_rgba(239,68,68,0.85)] disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Run again  →
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-2 md:grid-rows-2 gap-3">
        <RedPanel state={state} />
        <TargetPanel state={state} />
        <BluePanel state={state} />
        <VerifierPanel state={state} />
      </div>

      <Wizard state={state} />

      {state.messages.some((m) => m.level === "error") && (
        <div className="mt-2 space-y-1 flex-shrink-0">
          {state.messages
            .filter((m) => m.level === "error")
            .slice(-2)
            .map((m, i) => (
              <div
                key={i}
                className="text-xs rounded px-2.5 py-1 border border-rose-900 bg-rose-950/40 text-rose-300"
              >
                {m.text}
              </div>
            ))}
        </div>
      )}
    </section>
  );
}

function IdleLayout({
  technique,
  onSelect,
  onStart,
}: {
  technique: string | null;
  onSelect: (s: string) => void;
  onStart: () => void;
}) {
  const [introDone, setIntroDone] = useState(false);

  return (
    <div className="flex-1 flex flex-col items-center justify-center py-6 mx-auto w-full max-w-2xl">
      <div className="w-full min-h-[140px]">
        <Typewriter lines={INTRO_LINES} onComplete={() => setIntroDone(true)} />
      </div>

      {introDone && (
        <div className="w-full pl-fade-rise mt-24">
          <TechniquePicker
            selected={technique ?? ""}
            onSelect={onSelect}
            disabled={false}
          />
        </div>
      )}

      {introDone && technique && (
        <button
          onClick={onStart}
          className="pl-fade-rise mt-10 px-10 py-3.5 rounded-full text-base font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_44px_-6px_rgba(239,68,68,0.85)] transition-all hover:scale-[1.03]"
        >
          Run campaign  →
        </button>
      )}
    </div>
  );
}
