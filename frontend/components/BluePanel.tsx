"use client";

import { CampaignState } from "@/lib/useCampaign";
import { PanelShell } from "./PanelShell";
import { YamlBlock } from "./YamlBlock";

export function BluePanel({ state }: { state: CampaignState }) {
  const active = state.status === "running" && state.phase === "blue";
  const autoScrollKey = state.blueText.length + (state.blueRule ? 1 : 0);

  return (
    <PanelShell
      step="03"
      title="Blue Agent"
      tone="sky"
      active={active}
      autoScrollKey={autoScrollKey}
      enterDelayMs={220}
    >
      {!state.blueText && !state.blueRule ? (
        <p className="text-zinc-600">
          A Sigma detection rule will be written and shown here.
        </p>
      ) : (
        <>
          {state.blueText && !state.blueRule && (
            <p className="whitespace-pre-wrap text-zinc-300 leading-relaxed">
              {state.blueText}
              {active && (
                <span className="inline-block w-2 h-4 bg-sky-400 animate-pulse align-middle ml-0.5" />
              )}
            </p>
          )}

          {state.blueRule && (
            <div
              key={state.blueRule}
              className="pl-fade-rise rounded-md border border-sky-900/60 bg-sky-950/20 overflow-hidden shadow-[0_0_28px_-12px_rgba(56,189,248,0.45)]"
            >
              <div className="flex items-center justify-between px-2.5 py-1.5 border-b border-sky-900/60 text-[10px] uppercase tracking-wider text-sky-400 bg-sky-950/40">
                <span>Sigma rule</span>
                <button
                  onClick={() => download(state.blueRule!)}
                  className="px-2 py-0.5 rounded border border-sky-800 hover:border-sky-600 text-sky-300 normal-case tracking-normal text-[10px]"
                >
                  Download .yml
                </button>
              </div>
              <YamlBlock source={state.blueRule} />
            </div>
          )}
        </>
      )}
    </PanelShell>
  );
}

function download(yamlText: string) {
  const blob = new Blob([yamlText], { type: "text/yaml" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "redloop-rule.yml";
  a.click();
  URL.revokeObjectURL(url);
}
