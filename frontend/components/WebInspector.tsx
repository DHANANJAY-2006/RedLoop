"use client";

import {
  Activity,
  Bookmark,
  Binary,
  FlaskConical,
  FolderTree,
  GitCompare,
  LayoutDashboard,
  ListChecks,
  Repeat,
  ScrollText,
  ShieldAlert,
  Waypoints,
} from "./inspector/Icons";
import { clearHttpHistory, useHttpHistory } from "../lib/findingsStore";
import { getDesktopBridge } from "../lib/desktopBridge";
import {
  setInspectorNavigation,
  useInspectorStore,
  type InspectorTabId,
} from "../lib/inspectorStore";
import { DashboardTab, TargetTab } from "./inspector/DashboardAndTargetTabs";
import { LoggerTab, OrganizerTab, RulesTab } from "./inspector/OpsAndRulesTabs";
import { PassiveAuditTab, ProxyTab } from "./inspector/ProxyAndAuditTabs";
import {
  ComparerTab,
  DecoderTab,
  RepeaterTab,
  SequencerTab,
} from "./inspector/RepeaterAndTransformsTabs";

type Props = {
  onLaunchTool?: (subMode: string, seed?: string) => void;
};

export function WebInspector({ onLaunchTool }: Props) {
  const store = useInspectorStore();
  const history = useHttpHistory();
  const bridge = typeof window !== "undefined" ? getDesktopBridge() : null;

  const tabs: {
    id: InspectorTabId;
    label: string;
    icon: typeof LayoutDashboard;
    badge?: number | string;
    alert?: boolean;
  }[] = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    {
      id: "target",
      label: "Target",
      icon: FolderTree,
      badge: store.scopeHosts.length || undefined,
    },
    {
      id: "proxy",
      label: "Proxy",
      icon: Waypoints,
      badge: store.interceptQueue.length > 0 ? store.interceptQueue.length : history.length || undefined,
      alert: store.interceptEnabled,
    },
    {
      id: "audit",
      label: "Passive Audit",
      icon: ShieldAlert,
      badge: store.passiveIssues.length || undefined,
    },
    {
      id: "repeater",
      label: "Repeater",
      icon: Repeat,
      badge: store.repeaterTabs.length > 1 ? store.repeaterTabs.length : undefined,
    },
    { id: "decoder", label: "Decoder", icon: Binary },
    { id: "comparer", label: "Comparer", icon: GitCompare },
    { id: "sequencer", label: "Sequencer", icon: FlaskConical },
    { id: "logger", label: "Logger", icon: ScrollText },
    {
      id: "organizer",
      label: "Organizer",
      icon: Bookmark,
      badge: store.organizerItems.length || undefined,
    },
    { id: "rules", label: "Rules", icon: ListChecks },
  ];

  const handleSyncInterceptScope = (enabled: boolean, allRes: boolean, hosts: string[]) => {
    bridge?.setIntercept({
      enabled,
      allResources: allRes,
      scopeHosts: hosts,
    });
  };

  return (
    <div className="min-h-full bg-[#0b0d12] text-zinc-100 p-4 sm:p-6">
      <div className="max-w-[1440px] mx-auto space-y-4">
        {/* Header Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 pb-3.5">
          <div>
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-rose-500" />
              <h1 className="text-base font-semibold tracking-tight text-zinc-100">
                Web Proxy &amp; Inspector Suite
              </h1>
              {store.interceptEnabled && (
                <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/20 border border-rose-500/40 px-2 py-0.5 text-[10px] font-semibold text-rose-200 animate-pulse">
                  INTERCEPT ON
                </span>
              )}
            </div>
            <p className="text-xs text-zinc-400 mt-0.5">
              Target Scope · Proxy Intercept &amp; Match/Replace · Passive Security Audit · Multi-Tab Repeater · Decoder · Comparer · Sequencer · Logger · Organizer
            </p>
          </div>
        </div>

        {/* 11-Module Suite Nav */}
        <div className="flex flex-wrap items-center gap-1.5 rounded-xl border border-zinc-800/80 bg-zinc-950/80 p-1.5">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = store.activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setInspectorNavigation(t.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-rose-600/20 text-rose-100 border border-rose-500/40 shadow-sm"
                    : "text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-zinc-900"
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${t.alert ? "text-rose-400" : ""}`} />
                <span>{t.label}</span>
                {t.badge !== undefined && (
                  <span
                    className={`rounded-full px-1.5 py-0.2 text-[10px] font-mono ${
                      t.alert
                        ? "bg-rose-500 text-white"
                        : active
                        ? "bg-rose-500/30 text-rose-200"
                        : "bg-zinc-800 text-zinc-400"
                    }`}
                  >
                    {t.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Active Suite Panel */}
        <div>
          {store.activeTab === "dashboard" && (
            <DashboardTab
              store={store}
              history={history}
              onLaunchTool={onLaunchTool}
            />
          )}
          {store.activeTab === "target" && (
            <TargetTab
              store={store}
              history={history}
              onLaunchTool={onLaunchTool}
              onSyncInterceptScope={handleSyncInterceptScope}
            />
          )}
          {store.activeTab === "proxy" && (
            <ProxyTab
              store={store}
              history={history}
              onClearHistory={clearHttpHistory}
            />
          )}
          {store.activeTab === "audit" && <PassiveAuditTab store={store} />}
          {store.activeTab === "repeater" && <RepeaterTab store={store} />}
          {store.activeTab === "decoder" && <DecoderTab store={store} />}
          {store.activeTab === "comparer" && <ComparerTab store={store} />}
          {store.activeTab === "sequencer" && (
            <SequencerTab store={store} history={history} />
          )}
          {store.activeTab === "logger" && <LoggerTab store={store} history={history} />}
          {store.activeTab === "organizer" && <OrganizerTab store={store} />}
          {store.activeTab === "rules" && <RulesTab store={store} />}
        </div>
      </div>
    </div>
  );
}

export default WebInspector;
