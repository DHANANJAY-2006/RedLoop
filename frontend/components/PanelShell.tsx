"use client";

import { ReactNode, useEffect, useRef } from "react";

export type PanelTone = "rose" | "amber" | "sky" | "emerald";

const TONE_CLASSES: Record<
  PanelTone,
  { text: string; border: string; shadow: string; dot: string }
> = {
  rose: {
    text: "text-rose-400",
    border: "border-rose-500/60",
    shadow: "shadow-[0_0_32px_-8px_rgba(244,63,94,0.55)]",
    dot: "bg-rose-400",
  },
  amber: {
    text: "text-amber-300",
    border: "border-amber-400/60",
    shadow: "shadow-[0_0_32px_-8px_rgba(251,191,36,0.55)]",
    dot: "bg-amber-300",
  },
  sky: {
    text: "text-sky-400",
    border: "border-sky-500/60",
    shadow: "shadow-[0_0_32px_-8px_rgba(56,189,248,0.55)]",
    dot: "bg-sky-400",
  },
  emerald: {
    text: "text-emerald-400",
    border: "border-emerald-500/60",
    shadow: "shadow-[0_0_32px_-8px_rgba(52,211,153,0.55)]",
    dot: "bg-emerald-400",
  },
};

export function PanelShell({
  step,
  title,
  tone,
  active,
  autoScrollKey,
  enterDelayMs,
  children,
}: {
  step?: string;
  title: string;
  tone: PanelTone;
  active: boolean;
  autoScrollKey?: string | number;
  enterDelayMs?: number;
  children: ReactNode;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [autoScrollKey]);

  const c = TONE_CLASSES[tone];

  return (
    <div
      className={[
        "flex flex-col rounded-lg border bg-zinc-950/60 overflow-hidden min-h-[260px] md:min-h-0 md:h-full transition-shadow duration-300",
        active ? `${c.border} ${c.shadow}` : "border-zinc-800",
        enterDelayMs !== undefined ? "pl-panel-enter" : "",
      ].join(" ")}
      style={
        enterDelayMs !== undefined
          ? { animationDelay: `${enterDelayMs}ms` }
          : undefined
      }
    >
      <div className="flex items-center justify-between px-3 py-2 border-b border-zinc-800 bg-zinc-900/60">
        <div className="flex items-center gap-2">
          {step && (
            <span className="font-mono text-[10px] text-zinc-600 tabular-nums">
              {step}
            </span>
          )}
          <span
            className={`text-xs font-semibold uppercase tracking-widest ${c.text}`}
          >
            {title}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <span
            className={[
              "h-2 w-2 rounded-full",
              active ? `${c.dot} animate-pulse` : "bg-zinc-600",
            ].join(" ")}
          />
          <span className="text-[10px] uppercase tracking-wider text-zinc-500">
            {active ? "live" : "idle"}
          </span>
        </div>
      </div>
      <div
        ref={scrollRef}
        className="flex-1 overflow-auto px-3 py-2 text-sm font-mono text-zinc-300"
      >
        {children}
      </div>
    </div>
  );
}
