"use client";

import { useCallback, useEffect, useRef, useState } from "react";

export type TargetLogRecord = {
  id: string;
  ts: number;
  src_ip: string;
  method: string;
  path: string;
  status: number;
  user_agent: string;
  query: string;
  body_preview: string;
  latency_ms: number;
  label: string;
  run_id: string | null;
};

export type RedToolCall = {
  id: string;
  name: string;
  input: Record<string, unknown>;
  status?: number;
  preview?: string;
};

export type VerifierResult = {
  tp: number;
  tp_rate: number;
  fp: number;
  fp_rate: number;
  score: number;
  time_to_detect_ms: number | null;
  attack_logs_count: number;
  benign_logs_count: number;
};

export type CampaignState = {
  status: "idle" | "running" | "done" | "error";
  phase: "red" | "blue" | "verifier" | "recap" | null;
  redText: string;
  redToolCalls: RedToolCall[];
  targetLogs: TargetLogRecord[];
  blueText: string;
  blueRule: string | null;
  verifier: VerifierResult | null;
  recapText: string;
  messages: { level: "info" | "error"; text: string }[];
};

const INITIAL: CampaignState = {
  status: "idle",
  phase: null,
  redText: "",
  redToolCalls: [],
  targetLogs: [],
  blueText: "",
  blueRule: null,
  verifier: null,
  recapText: "",
  messages: [],
};

// On Vercel Services (including `vercel dev`), `/api/*` routes on the same
// origin unless NEXT_PUBLIC_API_URL is set (e.g. for Fly.io split deploys).
// Standalone local dev defaults to http://localhost:8080.
export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ??
  (process.env.NEXT_PUBLIC_DEPLOY_TARGET === "vercel"
    ? ""
    : "http://localhost:8080");

export function useCampaign() {
  const [state, setState] = useState<CampaignState>(INITIAL);
  const esRef = useRef<EventSource | null>(null);

  const stop = useCallback(() => {
    esRef.current?.close();
    esRef.current = null;
  }, []);

  useEffect(() => stop, [stop]);

  const start = useCallback((technique: string) => {
    stop();
    setState({ ...INITIAL, status: "running" });

    const url = `${API_BASE}/api/run?technique=${encodeURIComponent(technique)}`;
    const es = new EventSource(url);
    esRef.current = es;

    const handle = (raw: MessageEvent) => {
      try {
        const ev = JSON.parse(raw.data);
        setState((s) => reduce(s, ev));
      } catch {
        /* ignore malformed */
      }
    };

    const eventTypes = [
      "phase",
      "red_token",
      "red_tool_call",
      "red_tool_result",
      "target_log",
      "blue_token",
      "blue_rule",
      "verifier_result",
      "recap_token",
      "recap_done",
      "done",
      "error",
      "info",
    ];
    for (const t of eventTypes) es.addEventListener(t, handle as EventListener);

    es.onerror = () => {
      setState((s) =>
        s.status === "done" ? s : { ...s, status: "error" },
      );
      es.close();
    };
  }, [stop]);

  return { state, start, stop };
}

function reduce(s: CampaignState, ev: Record<string, unknown>): CampaignState {
  switch (ev.type) {
    case "phase":
      return { ...s, phase: ev.name as CampaignState["phase"] };

    case "red_token":
      return { ...s, redText: s.redText + (ev.text as string) };

    case "red_tool_call":
      return {
        ...s,
        redToolCalls: [
          ...s.redToolCalls,
          {
            id: ev.id as string,
            name: ev.name as string,
            input: (ev.input as Record<string, unknown>) ?? {},
          },
        ],
      };

    case "red_tool_result":
      return {
        ...s,
        redToolCalls: s.redToolCalls.map((c) =>
          c.id === (ev.id as string)
            ? { ...c, status: ev.status as number, preview: ev.preview as string }
            : c,
        ),
      };

    case "target_log":
      return {
        ...s,
        targetLogs: [...s.targetLogs, ev.record as TargetLogRecord],
      };

    case "blue_token":
      return { ...s, blueText: s.blueText + (ev.text as string) };

    case "blue_rule":
      return { ...s, blueRule: ev.yaml as string };

    case "verifier_result": {
      const { type, ...rest } = ev as VerifierResult & { type: string };
      void type;
      return { ...s, verifier: rest as VerifierResult };
    }

    case "recap_token":
      return { ...s, recapText: s.recapText + (ev.text as string) };

    case "recap_done":
      return s;

    case "done":
      return { ...s, status: "done", phase: null };

    case "error":
      return {
        ...s,
        status: "error",
        messages: [
          ...s.messages,
          { level: "error", text: (ev.message as string) ?? "unknown error" },
        ],
      };

    case "info":
      return {
        ...s,
        messages: [
          ...s.messages,
          { level: "info", text: (ev.message as string) ?? "" },
        ],
      };

    default:
      return s;
  }
}
