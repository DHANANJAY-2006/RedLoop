"use client";

import { useEffect, useState } from "react";
import { CampaignState } from "@/lib/useCampaign";
import { Typewriter } from "./Typewriter";

export function Wizard({ state }: { state: CampaignState }) {
  const [revealed, setRevealed] = useState(false);
  const [dismissed, setDismissed] = useState(false);

  // Reset whenever a new campaign begins.
  useEffect(() => {
    if (state.status === "running") {
      setRevealed(false);
      setDismissed(false);
    }
  }, [state.status]);

  const recapReady =
    !!state.recapText && (state.status === "done" || state.phase === "recap");

  if (!recapReady || dismissed) return null;

  return (
    <div className="fixed bottom-5 right-5 z-50 flex items-end gap-3 max-w-[calc(100vw-2.5rem)] pointer-events-none">
      <div className="pointer-events-auto pl-fade-rise relative flex-1 max-w-md rounded-2xl border border-red-500/40 bg-zinc-950 px-4 py-3 text-sm text-zinc-200 shadow-2xl shadow-red-500/20">
        {/* tail / pointer */}
        <span className="absolute -right-1.5 bottom-6 h-3 w-3 rotate-45 border-b border-r border-red-500/40 bg-zinc-950" />

        {!revealed ? (
          <>
            <p className="leading-relaxed">
              Do you desire wisdom, my child?
            </p>
            <div className="mt-2 flex items-center gap-4">
              <button
                onClick={() => setRevealed(true)}
                className="text-red-400 hover:text-red-300 font-semibold"
              >
                Yes →
              </button>
              <button
                onClick={() => setDismissed(true)}
                className="text-zinc-500 hover:text-zinc-300"
              >
                Not today
              </button>
            </div>
          </>
        ) : (
          <>
            <Typewriter
              lines={[state.recapText]}
              speedMs={14}
              pauseMs={0}
              startDelayMs={0}
            />
            <button
              onClick={() => setDismissed(true)}
              className="mt-2 text-[10px] uppercase tracking-widest text-zinc-500 hover:text-zinc-300"
            >
              Dismiss
            </button>
          </>
        )}
      </div>

      <div className="pointer-events-auto pl-wizard-float text-6xl select-none drop-shadow-[0_0_24px_rgba(239,68,68,0.55)]">
        <span aria-hidden>🧙‍♂️</span>
      </div>
    </div>
  );
}
