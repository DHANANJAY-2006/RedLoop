"use client";

import { CampaignState } from "@/lib/useCampaign";

type PhaseColor = "rose" | "amber" | "sky" | "emerald";
type PhaseStatus = "idle" | "active" | "done" | "error";

const PHASES: { key: string; label: string; color: PhaseColor }[] = [
  { key: "red", label: "Red", color: "rose" },
  { key: "target", label: "Target", color: "amber" },
  { key: "blue", label: "Blue", color: "sky" },
  { key: "verifier", label: "Verifier", color: "emerald" },
];

const COLOR_CLASSES: Record<
  PhaseColor,
  { active: string; dot: string; check: string }
> = {
  rose: {
    active:
      "border-rose-500/70 bg-rose-500/10 text-rose-200 shadow-[0_0_18px_-6px_rgba(244,63,94,0.45)]",
    dot: "bg-rose-400",
    check: "text-rose-400",
  },
  amber: {
    active:
      "border-amber-400/70 bg-amber-400/10 text-amber-200 shadow-[0_0_18px_-6px_rgba(251,191,36,0.45)]",
    dot: "bg-amber-300",
    check: "text-amber-300",
  },
  sky: {
    active:
      "border-sky-500/70 bg-sky-500/10 text-sky-200 shadow-[0_0_18px_-6px_rgba(56,189,248,0.45)]",
    dot: "bg-sky-400",
    check: "text-sky-400",
  },
  emerald: {
    active:
      "border-emerald-500/70 bg-emerald-500/10 text-emerald-200 shadow-[0_0_18px_-6px_rgba(52,211,153,0.45)]",
    dot: "bg-emerald-400",
    check: "text-emerald-400",
  },
};

export function PhaseIndicator({ state }: { state: CampaignState }) {
  // Hide entirely until the user clicks Run — no need to advertise the phases
  // before anything is happening.
  if (state.status === "idle") return null;

  const phaseStatus = (key: string): PhaseStatus => {
    const s = state.status;
    if (s === "error") return "error";
    if (s === "done") return "done";

    const phase = state.phase;

    // Red and Target run in lockstep — Target writes logs as Red attacks.
    if (key === "red" || key === "target") {
      if (phase === null) return "idle";
      if (phase === "red") return "active";
      return "done";
    }
    if (key === "blue") {
      if (phase === "blue") return "active";
      if (phase === "verifier") return "done";
      return "idle";
    }
    if (key === "verifier") {
      if (phase === "verifier") return "active";
      return "idle";
    }
    return "idle";
  };

  return (
    <div className="flex items-center gap-1.5 select-none">
      {PHASES.map((p, i) => (
        <div key={p.key} className="flex items-center gap-1.5">
          <Pill label={p.label} color={p.color} status={phaseStatus(p.key)} />
          {i < PHASES.length - 1 && (
            <span className="text-zinc-700 text-xs">→</span>
          )}
        </div>
      ))}
    </div>
  );
}

function Pill({
  label,
  color,
  status,
}: {
  label: string;
  color: PhaseColor;
  status: PhaseStatus;
}) {
  const c = COLOR_CLASSES[color];

  const cls =
    status === "active"
      ? `border ${c.active}`
      : status === "done"
      ? `border border-zinc-800 bg-zinc-950/60 text-zinc-300`
      : status === "error"
      ? `border border-rose-900/60 bg-rose-950/30 text-rose-400`
      : `border border-zinc-800/80 bg-zinc-950/30 text-zinc-600`;

  return (
    <div
      className={`flex items-center gap-1.5 px-2 py-1 rounded text-[11px] uppercase tracking-wider font-semibold transition-all ${cls}`}
    >
      {status === "active" && (
        <span className={`h-1.5 w-1.5 rounded-full ${c.dot} animate-pulse`} />
      )}
      {status === "done" && (
        <span className={`text-[10px] leading-none ${c.check}`}>✓</span>
      )}
      {status === "idle" && (
        <span className="h-1.5 w-1.5 rounded-full bg-zinc-700" />
      )}
      {status === "error" && <span className="text-[10px] leading-none">!</span>}
      <span>{label}</span>
    </div>
  );
}
