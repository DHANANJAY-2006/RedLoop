"use client";

import { ReactNode } from "react";

// Lightweight YAML highlighter purpose-built for the small Sigma rules
// produced by the Blue agent. Not a full YAML parser — just colors keys,
// values, modifiers (|contains, |startswith), quoted strings, and list
// dashes so the rule reads at a glance.

const KEY_LINE = /^(\s*)(-\s+)?([^:#\s][^:]*?)(\|[a-z_]+)?(:)\s*(.*)$/;
const LIST_ITEM = /^(\s*)(-\s+)(.*)$/;
const COMMENT = /^(\s*)(#.*)$/;
const QUOTED = /^['"].*['"]$/;
const NUMERIC = /^-?\d+(\.\d+)?$/;
const BOOLEAN = /^(true|false|null|~)$/i;

export function YamlBlock({ source }: { source: string }) {
  const lines = source.split("\n");
  return (
    <pre className="p-3 text-xs leading-relaxed overflow-auto whitespace-pre font-mono text-zinc-300">
      {lines.map((line, i) => (
        <div key={i}>{tokenize(line)}</div>
      ))}
    </pre>
  );
}

function tokenize(line: string): ReactNode {
  if (line.length === 0) return " ";

  let m = line.match(COMMENT);
  if (m) {
    return (
      <>
        <span>{m[1]}</span>
        <span className="text-zinc-600 italic">{m[2]}</span>
      </>
    );
  }

  m = line.match(KEY_LINE);
  if (m) {
    const [, indent, dash, key, modifier, colon, value] = m;
    return (
      <>
        <span>{indent}</span>
        {dash ? <span className="text-zinc-500">{dash}</span> : null}
        <span className="text-sky-300">{key}</span>
        {modifier ? <span className="text-red-400">{modifier}</span> : null}
        <span className="text-zinc-600">{colon}</span>
        {value ? <> {renderValue(value)}</> : null}
      </>
    );
  }

  m = line.match(LIST_ITEM);
  if (m) {
    const [, indent, dash, value] = m;
    return (
      <>
        <span>{indent}</span>
        <span className="text-zinc-500">{dash}</span>
        {renderValue(value)}
      </>
    );
  }

  return <span className="text-zinc-300">{line}</span>;
}

function renderValue(value: string): ReactNode {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (QUOTED.test(trimmed)) {
    return <span className="text-amber-300">{value}</span>;
  }
  if (NUMERIC.test(trimmed)) {
    return <span className="text-emerald-400">{value}</span>;
  }
  if (BOOLEAN.test(trimmed)) {
    return <span className="text-red-400">{value}</span>;
  }
  return <span className="text-zinc-200">{value}</span>;
}
