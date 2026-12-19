import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Brain,
  Download,
  FileCheck2,
  Globe,
  Menu,
  Play,
  Plus,
  Shield,
  Sliders,
  Terminal,
  X,
} from 'lucide-react';
import type {
  ContextHistoryEntry,
  ContextSnapshot,
  DecisionRecord,
  DecoyInteraction,
  LabStateSummary,
  MonitoredWebsite,
  NormalizedEvent,
  PolicyConfig,
  QuarantinedRecord,
  SecurityAlert,
  SelfAuditReport,
  SessionRecord,
  TrafficTimelinePoint,
} from './types/deception';
import { SecurityAnalyticsOverview } from './components/SecurityAnalyticsOverview';
import { WebsiteManagementDashboard } from './components/WebsiteManagementDashboard';
import { SocOverview } from './components/SocOverview';
import { TrafficProbeLab } from './components/TrafficProbeLab';
import { MlModelLab } from './components/MlModelLab';
import { PolicyContextStudio } from './components/PolicyContextStudio';
import { EvaluationWorkbench } from './components/EvaluationWorkbench';
import { AuditAndArtifacts } from './components/AuditAndArtifacts';

type NavTab =
  | 'overview'
  | 'adaptive_engine'
  | 'traffic'
  | 'ml'
  | 'policy'
  | 'evaluation'
  | 'audit'
  | 'websites';

interface OverviewPayload {
  summary: LabStateSummary;
  context: ContextSnapshot;
  contextHistory: ContextHistoryEntry[];
  policyConfig: PolicyConfig;
  sessions: SessionRecord[];
  decisions: DecisionRecord[];
  quarantined: QuarantinedRecord[];
  websites: MonitoredWebsite[];
  recentEvents: NormalizedEvent[];
  alerts: SecurityAlert[];
  decoyInteractions: DecoyInteraction[];
  selfAuditReports: SelfAuditReport[];
  trafficTimeline: TrafficTimelinePoint[];
  sampleJsonl: string;
}

const ANALYTICS_NAV: Array<{
  id: NavTab;
  label: string;
  breadcrumb: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Overview', breadcrumb: 'Overview', icon: Shield },
  {
    id: 'adaptive_engine',
    label: 'Adaptive Engine',
    breadcrumb: 'Adaptive Engine',
    icon: Activity,
  },
  { id: 'ml', label: 'ML Model Lab', breadcrumb: 'ML Model Lab', icon: Brain },
  {
    id: 'traffic',
    label: 'Traffic & Probe Lab',
    breadcrumb: 'Traffic & Probe Lab',
    icon: Terminal,
  },
  { id: 'policy', label: 'Policy & Context', breadcrumb: 'Policy & Context', icon: Sliders },
  {
    id: 'evaluation',
    label: 'Evaluation & Ablation',
    breadcrumb: 'Evaluation & Ablation',
    icon: BarChart3,
  },
  {
    id: 'audit',
    label: 'Audit & Python Bundle',
    breadcrumb: 'Audit & Python Bundle',
    icon: FileCheck2,
  },
];

const PROFILER_SHORT: Record<PolicyConfig['profiler_mode'], string> = {
  gbdt_lightgbm_v1: 'GBDT (LightGBM-style)',
  logreg_ml_v1: 'Multinomial LogReg',
  rule_engine_v1: 'Rule Engine v1',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [selectedWebsiteId, setSelectedWebsiteId] = useState<string>('all');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [data, setData] = useState<OverviewPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [runningPipeline, setRunningPipeline] = useState(false);
  const [downloadingZip, setDownloadingZip] = useState(false);
  const [zipError, setZipError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    try {
      const qs =
        selectedWebsiteId !== 'all' ? `?websiteId=${encodeURIComponent(selectedWebsiteId)}` : '';
      const resp = await fetch(`/api/overview${qs}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = (await resp.json()) as OverviewPayload;
      setData(payload);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load platform state');
    } finally {
      setLoading(false);
    }
  }, [selectedWebsiteId]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const handleRunPipeline = async () => {
    setRunningPipeline(true);
    try {
      const resp = await fetch('/api/pipeline/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      if (!resp.ok) throw new Error('Pipeline execution failed');
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Pipeline error');
    } finally {
      setRunningPipeline(false);
    }
  };

  const handleDownloadZip = async () => {
    setDownloadingZip(true);
    setZipError(null);
    try {
      const resp = await fetch('/api/export/project-zip');
      if (!resp.ok) throw new Error(`Download failed (HTTP ${resp.status})`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'aegisdecept-offline.zip';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (err) {
      setZipError(
        err instanceof Error ? err.message : 'Download blocked. Try running locally or via GitHub.',
      );
    } finally {
      setDownloadingZip(false);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    await fetch(`/api/alerts/${alertId}/ack`, { method: 'POST' });
    await loadOverview();
  };

  const handleRunSelfAudit = async () => {
    await fetch('/api/self-audit/run', { method: 'POST' });
    await loadOverview();
  };

  const currentBreadcrumb =
    activeTab === 'websites'
      ? 'Monitored Websites'
      : ANALYTICS_NAV.find((n) => n.id === activeTab)?.breadcrumb || 'Overview';

  const SidebarInner = (
    <>
      <div className="h-16 px-6 flex items-center gap-2.5 border-b border-slate-200">
        <Shield className="w-4 h-4 text-sky-700 shrink-0" />
        <a
          href="#overview"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('overview');
            setMobileMenuOpen(false);
          }}
          className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
        >
          AegisDecept Lab
        </a>
      </div>

      <nav className="flex-1 p-4 space-y-5 overflow-y-auto">
        <div className="space-y-1">
          <div className="px-3 pb-1 text-[11px] font-medium text-slate-400">
            Security Analytics
          </div>
          {ANALYTICS_NAV.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full px-3.5 py-2.5 rounded-lg text-sm font-medium flex items-center gap-3 transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-sky-50 text-sky-800'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-sky-700' : 'text-slate-400'}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="space-y-1 pt-3 border-t border-slate-200">
          <div className="px-3 pb-1 text-[11px] font-medium text-slate-400">
            Website Management
          </div>
          <button
            type="button"
            onClick={() => {
              setActiveTab('websites');
              setMobileMenuOpen(false);
            }}
            className={`w-full px-3.5 py-2.5 rounded-lg text-sm font-medium flex items-center gap-3 transition-colors whitespace-nowrap ${
              activeTab === 'websites'
                ? 'bg-sky-50 text-sky-800'
                : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
            }`}
          >
            <Globe
              className={`w-4 h-4 shrink-0 ${
                activeTab === 'websites' ? 'text-sky-700' : 'text-slate-400'
              }`}
            />
            <span>Monitored Websites</span>
          </button>
        </div>
      </nav>

      {data && (
        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-2">
          <button
            type="button"
            onClick={() => void handleDownloadZip()}
            disabled={downloadingZip}
            className="w-full px-3 py-2 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 text-xs font-medium rounded-lg flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5 text-sky-700" />
            {downloadingZip ? 'Preparing ZIP...' : 'Download Offline ZIP'}
          </button>
          <div className="pt-1 space-y-1 font-mono tabular-nums text-[11px]">
            <div className="font-sans font-medium text-slate-700 text-xs">Active Config</div>
            <div>Model: {PROFILER_SHORT[data.policyConfig.profiler_mode]}</div>
            <div>
              Zone: {data.context.network_zone} · Ctx v{data.context.context_version}
            </div>
            <div>
              Scope Gate 5.6: {data.context.high_interaction_approved ? 'Approved' : 'Gated Off'}
            </div>
          </div>
        </div>
      )}
    </>
  );

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        {SidebarInner}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/30"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-50 w-64 bg-white h-full border-r border-slate-200 flex flex-col">
            <div className="absolute top-3 right-3">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-500 hover:text-slate-900"
                aria-label="Close navigation"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {SidebarInner}
          </aside>
        </div>
      )}

      {/* Main Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-4 shrink-0 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 text-slate-600 hover:text-slate-900 rounded-lg border border-slate-200"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-sm text-slate-500 truncate">
              <span>{activeTab === 'websites' ? 'Website Management' : 'Security Analytics'}</span>
              <span className="mx-2 text-slate-300">/</span>
              <span className="font-semibold text-slate-900">{currentBreadcrumb}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setActiveTab('websites')}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5 text-sky-700" />
              Add Website Link
            </button>
            <a
              href="/api/audit/export"
              className="hidden md:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Export Audit
            </a>
            <button
              type="button"
              onClick={handleRunPipeline}
              disabled={runningPipeline}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {runningPipeline ? 'Evaluating...' : 'Run Pipeline'}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-8 max-w-[1360px] w-full mx-auto">
          {zipError && (
            <div className="mb-4 p-3.5 bg-amber-50 border border-amber-200 rounded-xl text-xs text-amber-800 flex items-center justify-between gap-3">
              <span>{zipError}</span>
              <button
                type="button"
                onClick={() => setZipError(null)}
                className="font-medium underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {loading && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {[1, 2, 3, 4].map((n) => (
                  <div
                    key={n}
                    className="h-24 bg-white border border-slate-200 rounded-xl"
                  />
                ))}
              </div>
              <div className="h-64 bg-white border border-slate-200 rounded-xl" />
            </div>
          )}

          {error && (
            <div className="mb-6 p-4 bg-rose-50 border border-rose-200 rounded-xl text-xs text-rose-800 flex items-center justify-between">
              <span>Error: {error}</span>
              <button
                type="button"
                onClick={loadOverview}
                className="font-medium underline hover:text-rose-950"
              >
                Retry
              </button>
            </div>
          )}

          {!loading && data && (
            <>
              {activeTab === 'overview' && (
                <SecurityAnalyticsOverview
                  summary={data.summary}
                  websites={data.websites}
                  selectedWebsiteId={selectedWebsiteId}
                  onSelectWebsiteId={setSelectedWebsiteId}
                  recentEvents={data.recentEvents}
                  alerts={data.alerts}
                  decoyInteractions={data.decoyInteractions}
                  selfAuditReports={data.selfAuditReports}
                  trafficTimeline={data.trafficTimeline}
                  onAckAlert={handleAckAlert}
                  onRunSelfAudit={handleRunSelfAudit}
                />
              )}

              {activeTab === 'websites' && (
                <WebsiteManagementDashboard
                  websites={data.websites}
                  availableDecoys={data.context.decoys}
                  onRefresh={loadOverview}
                  onInspectWebsiteAnalytics={(websiteId) => {
                    setSelectedWebsiteId(websiteId);
                    setActiveTab('overview');
                  }}
                />
              )}

              {activeTab === 'adaptive_engine' && (
                <SocOverview
                  summary={data.summary}
                  decisions={data.decisions}
                  sessions={data.sessions}
                  onRunPipeline={handleRunPipeline}
                  isRunningPipeline={runningPipeline}
                />
              )}

              {activeTab === 'traffic' && (
                <TrafficProbeLab
                  sampleJsonl={data.sampleJsonl}
                  quarantined={data.quarantined}
                  onRefresh={loadOverview}
                />
              )}

              {activeTab === 'ml' && <MlModelLab onModelUpdated={loadOverview} />}

              {activeTab === 'policy' && (
                <PolicyContextStudio
                  context={data.context}
                  contextHistory={data.contextHistory}
                  policyConfig={data.policyConfig}
                  sessions={data.sessions}
                  onRefresh={loadOverview}
                />
              )}

              {activeTab === 'evaluation' && (
                <EvaluationWorkbench policyConfig={data.policyConfig} />
              )}

              {activeTab === 'audit' && (
                <AuditAndArtifacts
                  decisions={data.decisions}
                  quarantined={data.quarantined}
                  initialVerification={data.summary.chain_verification}
                  onRefresh={loadOverview}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
