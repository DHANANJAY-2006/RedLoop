"use client";

export function RedGptPanel({
  onNavigate,
}: {
  onNavigate: (view: "home" | "arena" | "shield" | "eye" | "gold") => void;
}) {
  return (
    <div className="flex-1 flex items-center justify-center py-8">
      <div className="pl-fade-rise w-full max-w-xl rounded-lg border border-zinc-800 bg-zinc-950/60 overflow-hidden shadow-[0_0_40px_-14px_rgba(239,68,68,0.35)]">
        <div className="flex items-center justify-between px-3 py-2 border-b border-zinc-800 bg-zinc-900/60">
          <div className="flex items-center gap-2">
            <span className="font-mono text-[10px] text-zinc-600">04</span>
            <span className="text-xs font-semibold uppercase tracking-widest text-red-400">
              Red-GPT
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-red-500 animate-pulse" />
            <span className="text-[10px] uppercase tracking-wider text-zinc-400">
              Under Construction
            </span>
          </div>
        </div>

        <div className="p-6 md:p-8 space-y-4">
          <div className="inline-flex items-center gap-2 rounded-full border border-red-500/40 bg-red-500/10 px-3 py-1 text-[11px] font-mono uppercase tracking-wider text-red-300">
            <span className="h-1.5 w-1.5 rounded-full bg-red-400 animate-pulse" />
            Module Under Construction
          </div>

          <h2 className="text-xl md:text-2xl font-semibold text-zinc-100 tracking-tight">
            Red-GPT is being built.
          </h2>

          <p className="text-sm text-zinc-400 leading-relaxed">
            This workspace will provide a conversational security &amp;
            detection-engineering assistant for analyzing findings, tuning Sigma
            rules, and guiding remediation inside authorized RedLoop workflows.
          </p>

          <div className="rounded border border-zinc-800/80 bg-zinc-900/50 px-3 py-2.5 font-mono text-xs text-zinc-500">
            status: <span className="text-red-400">coming_soon</span> · explore
            the active modules below in the meantime.
          </div>

          <div className="pt-2 flex flex-wrap gap-2.5">
            <button
              onClick={() => onNavigate("arena")}
              className="px-4 py-2 rounded-full text-xs font-semibold bg-red-600 hover:bg-red-500 text-white shadow-[0_0_24px_-6px_rgba(239,68,68,0.85)] transition-all"
            >
              Open Red-Arena →
            </button>
            <button
              onClick={() => onNavigate("shield")}
              className="px-4 py-2 rounded-full text-xs font-semibold border border-zinc-700 bg-zinc-900/70 hover:border-red-500/60 hover:text-red-200 text-zinc-200 transition-all"
            >
              Open Red-Shield →
            </button>
            <button
              onClick={() => onNavigate("eye")}
              className="px-4 py-2 rounded-full text-xs font-semibold border border-zinc-700 bg-zinc-900/70 hover:border-red-500/60 hover:text-red-200 text-zinc-200 transition-all"
            >
              Open Red-Eye →
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
