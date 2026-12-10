"use client";

import { CampaignState, TargetLogRecord } from "@/lib/useCampaign";
import { PanelShell } from "./PanelShell";

export function TargetPanel({ state }: { state: CampaignState }) {
  const active = state.status === "running" && state.phase === "red";
  const autoScrollKey = state.targetLogs.length;

  return (
    <PanelShell
      step="02"
      title="Target — access log"
      tone="amber"
      active={active}
      autoScrollKey={autoScrollKey}
      enterDelayMs={110}
    >
      {state.targetLogs.length === 0 ? (
        <p className="text-zinc-600">
          Live access log of every request hitting the vulnerable app.
        </p>
      ) : (
        <div className="space-y-0.5">
          {state.targetLogs.map((r) => (
            <LogRow key={r.id} r={r} />
          ))}
        </div>
      )}
    </PanelShell>
  );
}

function LogRow({ r }: { r: TargetLogRecord }) {
  const ok = r.status < 400;
  const isAttack = r.label === "attack";
  return (
    <div
      className={[
        "text-xs tabular-nums grid grid-cols-[auto_auto_1fr_auto] gap-x-2 px-1.5 py-0.5 rounded",
        isAttack ? "bg-rose-950/30" : "",
      ].join(" ")}
    >
      <span className="text-zinc-500">
        {new Date(r.ts * 1000).toLocaleTimeString([], { hour12: false })}
      </span>
      <span className="text-zinc-400 w-10 inline-block">{r.method}</span>
      <span className="text-zinc-200 truncate">
        {r.path}
        {r.query ? `?${r.query}` : ""}
        {r.body_preview ? (
          <span className="text-zinc-500"> · {r.body_preview}</span>
        ) : null}
      </span>
      <span className={ok ? "text-emerald-400" : "text-amber-400"}>
        {r.status}
      </span>
    </div>
  );
}
