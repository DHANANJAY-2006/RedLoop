"use client";

import { CampaignState } from "@/lib/useCampaign";
import { PanelShell } from "./PanelShell";

export function RedPanel({ state }: { state: CampaignState }) {
  const active = state.status === "running" && state.phase === "red";
  const autoScrollKey = state.redText.length + state.redToolCalls.length * 1000;

  return (
    <PanelShell
      step="01"
      title="Red Agent"
      tone="rose"
      active={active}
      autoScrollKey={autoScrollKey}
      enterDelayMs={0}
    >
      {state.redText && (
        <p className="whitespace-pre-wrap text-zinc-300 leading-relaxed">
          {state.redText}
          {active && <span className="inline-block w-2 h-4 bg-rose-400 animate-pulse align-middle ml-0.5" />}
        </p>
      )}

      {state.redToolCalls.length > 0 && (
        <div className="mt-3 space-y-2">
          {state.redToolCalls.map((c) => {
            const method = (c.input.method as string) ?? "?";
            const path = (c.input.path as string) ?? "";
            const body = c.input.body as string | undefined;
            const ok = c.status && c.status < 400;
            return (
              <div
                key={c.id}
                className="rounded border border-zinc-800 bg-zinc-900/80 px-2.5 py-1.5 text-xs"
              >
                <div className="flex items-center gap-2">
                  <span className="text-red-400 font-semibold">
                    {c.name}
                  </span>
                  <span className="text-zinc-500">{method}</span>
                  <span className="text-zinc-300 truncate">{path}</span>
                  {c.status !== undefined && (
                    <span
                      className={[
                        "ml-auto tabular-nums",
                        ok ? "text-emerald-400" : "text-amber-400",
                      ].join(" ")}
                    >
                      {c.status}
                    </span>
                  )}
                </div>
                {body && (
                  <div className="mt-1 text-zinc-500 break-all">
                    body: <span className="text-zinc-400">{body}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {!state.redText && state.redToolCalls.length === 0 && (
        <EmptyState text="Reasoning + sandboxed HTTP attacks will stream here." />
      )}
    </PanelShell>
  );
}

function EmptyState({ text }: { text: string }) {
  return <p className="text-zinc-600 italic">{text}</p>;
}
