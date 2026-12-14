"use client";

import { useSyncExternalStore } from "react";
import type { DesktopHttpHistoryEvent } from "./desktopBridge";

export type ActivePageAudit = {
  url: string;
  grade: "A" | "B" | "C" | "D" | "F";
  score: number;
  isHttps: boolean;
  missingHeaders: string[];
  presentHeaders: string[];
  issues: string[];
  server?: string;
  checkedAt: number;
};

export type CapturedTrafficEvent = {
  id: string;
  ts: string;
  method: string;
  url: string;
  path: string;
  status: number;
  resourceType: string;
  role: string;
  actor: string;
  note: string;
};

export type WorkspaceFindingsContext = {
  scanner?: {
    mode: string;
    target: string;
    policy: { status: string; score: number };
    findings: {
      severity: string;
      title: string;
      cwe?: string;
      remediation?: string;
      description?: string;
    }[];
    updatedAt: number;
  };
  forensics?: {
    filename: string;
    eventCount: number;
    mitre: { id: string; name: string; tactic?: string }[];
    iocs: { value: string; kind?: string }[];
    chains: { title?: string; summary?: string }[];
    updatedAt: number;
  };
  traffic?: {
    target: string;
    inputMode: string;
    scorecard: { score: number; passedCount: number; flaggedCount: number };
    findings: { severity: string; title: string; description: string }[];
    updatedAt: number;
  };
  detection?: {
    technique: string;
    verifier: { score: number; tp_rate: number; fp_rate: number } | null;
    updatedAt: number;
  };
  activePage?: ActivePageAudit | null;
  pendingTrafficTrace?: string | null;
};

const STORAGE_KEY = "redloop.workspace_findings.v1";

let state: WorkspaceFindingsContext = {};
let httpHistoryState: DesktopHttpHistoryEvent[] = [];
const listeners = new Set<() => void>();
const historyListeners = new Set<() => void>();

function loadInitial() {
  if (typeof window === "undefined") return;
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (raw) {
      state = JSON.parse(raw) as WorkspaceFindingsContext;
    }
  } catch {
    state = {};
  }
}

if (typeof window !== "undefined") {
  loadInitial();
}

function emit() {
  if (typeof window !== "undefined") {
    try {
      window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      /* ignore storage quota errors */
    }
  }
  listeners.forEach((fn) => fn());
}

export function updateFindingsContext(patch: Partial<WorkspaceFindingsContext>) {
  state = { ...state, ...patch };
  emit();
}

export function clearFindingsContext() {
  state = {};
  emit();
}

export function getFindingsContext(): WorkspaceFindingsContext {
  return state;
}

export function useFindingsContext(): WorkspaceFindingsContext {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => state,
    () => EMPTY_SNAPSHOT,
  );
}

export function pushHttpHistory(ev: DesktopHttpHistoryEvent) {
  httpHistoryState = [ev, ...httpHistoryState].slice(0, 300);
  historyListeners.forEach((fn) => fn());
}

export function clearHttpHistory() {
  httpHistoryState = [];
  historyListeners.forEach((fn) => fn());
}

const EMPTY_HISTORY: DesktopHttpHistoryEvent[] = [];

export function useHttpHistory(): DesktopHttpHistoryEvent[] {
  return useSyncExternalStore(
    (cb) => {
      historyListeners.add(cb);
      return () => historyListeners.delete(cb);
    },
    () => httpHistoryState,
    () => EMPTY_HISTORY,
  );
}

const EMPTY_SNAPSHOT: WorkspaceFindingsContext = {};
