"use client";

type Technique = {
  short: string;
  name: string;
  signature: string;
  description: string;
};

const TECHNIQUES: Technique[] = [
  {
    short: "sqli",
    name: "SQL Injection",
    signature: "'--",
    description: "Inject SQL into the login form to log in as admin without the password.",
  },
  {
    short: "path_traversal",
    name: "Path Traversal",
    signature: "../",
    description: "Use ../ to read files outside the public folder.",
  },
  {
    short: "brute_force",
    name: "Brute Force",
    signature: "× × ×",
    description: "Guess common passwords for the admin account.",
  },
];

export function TechniquePicker({
  selected,
  onSelect,
  disabled,
}: {
  selected: string;
  onSelect: (short: string) => void;
  disabled: boolean;
}) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-2 w-full">
      {TECHNIQUES.map((t) => {
        const active = selected === t.short;
        return (
          <button
            key={t.short}
            onClick={() => onSelect(t.short)}
            disabled={disabled}
            className={[
              "group relative rounded-lg border px-3 py-2.5 text-left transition-all",
              active
                ? "border-red-500/80 bg-red-500/[0.08] shadow-[0_0_0_1px_rgba(239,68,68,0.35),0_0_24px_-6px_rgba(239,68,68,0.45)]"
                : "border-zinc-800 bg-zinc-950/60 hover:border-zinc-600 hover:bg-zinc-900/60",
              disabled && "opacity-50 cursor-not-allowed",
            ]
              .filter(Boolean)
              .join(" ")}
          >
            <div className="flex items-center justify-between gap-3 whitespace-nowrap">
              <span
                className={[
                  "text-sm font-semibold tracking-tight",
                  active ? "text-red-100" : "text-zinc-100",
                ].join(" ")}
              >
                {t.name}
              </span>
              <span
                className={[
                  "font-mono text-[11px] px-1.5 py-0.5 rounded",
                  active
                    ? "text-red-300 bg-red-500/10"
                    : "text-zinc-500 bg-zinc-900 group-hover:text-zinc-300",
                ].join(" ")}
              >
                {t.signature}
              </span>
            </div>

            {active && (
              <span className="absolute top-2 right-2 h-1.5 w-1.5 rounded-full bg-red-400 animate-pulse" />
            )}

            {/* Hover tooltip — positioned ABOVE the card to avoid overlap with the Run button below */}
            <div className="pointer-events-none absolute left-1/2 -translate-x-1/2 bottom-full mb-2 w-44 max-w-[calc(100vw-32px)] rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-[10px] leading-snug text-zinc-400 shadow-lg shadow-black/60 opacity-0 -translate-y-1 group-hover:opacity-100 group-hover:translate-y-0 transition-all duration-150">
              {t.description}
            </div>
          </button>
        );
      })}
    </div>
  );
}
