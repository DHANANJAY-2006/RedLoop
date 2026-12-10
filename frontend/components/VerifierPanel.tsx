"use client";

import { useEffect, useState } from "react";
import { CampaignState } from "@/lib/useCampaign";
import { PanelShell } from "./PanelShell";

export function VerifierPanel({ state }: { state: CampaignState }) {
  const active = state.status === "running" && state.phase === "verifier";
  const v = state.verifier;

  // Bump a key whenever a fresh verifier_result arrives so the stat tiles
  // re-mount and re-play their fade-rise animation.
  const [animKey, setAnimKey] = useState(0);
  useEffect(() => {
    if (v) setAnimKey((n) => n + 1);
  }, [v]);

  return (
    <PanelShell
      step="04"
      title="Verifier"
      tone="emerald"
      active={active}
      autoScrollKey={v ? animKey : 0}
      enterDelayMs={330}
    >
      {!v ? (
        <p className="text-zinc-600">
          Score: true positives, false positives, time-to-detect.
        </p>
      ) : (
        <div key={animKey} className="grid grid-cols-2 gap-3">
          <Stat
            label="True Positives"
            value={`${v.tp} / ${v.attack_logs_count}`}
            sub={`${(v.tp_rate * 100).toFixed(0)}% of attack traffic`}
            tone="good"
            delayMs={0}
          />
          <Stat
            label="False Positives"
            value={`${v.fp} / ${v.benign_logs_count}`}
            sub={`${(v.fp_rate * 100).toFixed(1)}% of benign traffic`}
            tone={v.fp_rate <= 0.02 ? "good" : v.fp_rate <= 0.1 ? "warn" : "bad"}
            delayMs={70}
          />
          <Stat
            label="Score"
            value={v.score.toFixed(2)}
            sub="TP rate − FP rate"
            tone={v.score >= 0.8 ? "good" : v.score >= 0.4 ? "warn" : "bad"}
            delayMs={140}
            celebrate={v.score >= 0.8}
          />
          <Stat
            label="Time to detect"
            value={
              v.time_to_detect_ms === null
                ? "—"
                : `${v.time_to_detect_ms.toFixed(0)} ms`
            }
            sub="from first attack request"
            tone="neutral"
            delayMs={210}
          />
        </div>
      )}
    </PanelShell>
  );
}

function Stat({
  label,
  value,
  sub,
  tone,
  delayMs,
  celebrate,
}: {
  label: string;
  value: string;
  sub: string;
  tone: "good" | "warn" | "bad" | "neutral";
  delayMs: number;
  celebrate?: boolean;
}) {
  const toneColor = {
    good: "text-emerald-400",
    warn: "text-amber-400",
    bad: "text-rose-400",
    neutral: "text-zinc-200",
  }[tone];
  return (
    <div
      className={[
        celebrate ? "pl-celebrate" : "pl-fade-rise",
        "rounded border border-zinc-800 bg-zinc-900/60 p-3",
      ].join(" ")}
      style={{ animationDelay: `${delayMs}ms` }}
    >
      <div className="text-[10px] uppercase tracking-wider text-zinc-500">
        {label}
      </div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${toneColor}`}>
        {value}
      </div>
      <div className="mt-0.5 text-xs text-zinc-500">{sub}</div>
    </div>
  );
}
