import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  Search,
  ChevronRight,
  Lock,
} from 'lucide-react';
import type {
  BehaviourStage,
  DecisionRecord,
  LabStateSummary,
  SessionRecord,
} from '../types/deception';

interface SocOverviewProps {
  summary: LabStateSummary;
  decisions: DecisionRecord[];
  sessions: SessionRecord[];
  onRunPipeline: () => Promise<void>;
  isRunningPipeline: boolean;
}

const STAGE_LABEL: Record<BehaviourStage, string> = {
  reconnaissance: 'Reconnaissance',
  credential_probing: 'Credential Probing',
  exploitation: 'Exploitation',
  post_compromise: 'Post-Compromise',
  benign: 'Benign Baseline',
  unknown: 'Unknown / Ambiguous',
};

const STAGE_TONE: Record<BehaviourStage, string> = {
  reconnaissance: 'text-sky-700',
  credential_probing: 'text-amber-700',
  exploitation: 'text-rose-700',
  post_compromise: 'text-red-700',
  benign: 'text-emerald-700',
  unknown: 'text-slate-600',
};

export const SocOverview: React.FC<SocOverviewProps> = ({
  summary,
  decisions,
  sessions,
  onRunPipeline,
  isRunningPipeline,
}) => {
  const [stageFilter, setStageFilter] = useState<'all' | BehaviourStage>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedDecisionId, setSelectedDecisionId] = useState<string | null>(null);

  const filteredDecisions = useMemo(() => {
    return decisions.filter((d) => {
      if (stageFilter !== 'all' && d.behaviour_profile.stage !== stageFilter) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          d.session_id.toLowerCase().includes(q) ||
          d.selected_decoy.toLowerCase().includes(q) ||
          d.behaviour_profile.stage.toLowerCase().includes(q) ||
          d.rationale.toLowerCase().includes(q) ||
          (d.reason_codes || []).some((c) => c.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [decisions, stageFilter, searchQuery]);

  const activeDecision = useMemo(() => {
    if (!filteredDecisions.length) return null;
    if (selectedDecisionId) {
      const found = filteredDecisions.find((d) => d.decision_id === selectedDecisionId);
      if (found) return found;
    }
    return filteredDecisions[0];
  }, [filteredDecisions, selectedDecisionId]);

  const activeSession = useMemo(() => {
    if (!activeDecision) return null;
    return sessions.find((s) => s.session_id === activeDecision.session_id) || null;
  }, [activeDecision, sessions]);

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Decisions Logged</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {summary.total_decisions}
            </span>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {summary.total_sessions} sess · {summary.total_events} ev
            </span>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">ML GBDT Test Macro-F1</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold text-sky-800 font-mono tabular-nums">
              {summary.ml_gbdt_test_f1_pct.toFixed(1)}%
            </span>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              LR {summary.ml_logreg_test_f1_pct.toFixed(1)}%
            </span>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Avg Selection Latency</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {summary.avg_latency_ms.toFixed(3)} ms
            </span>
            <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700">
              <ShieldCheck className="w-3.5 h-3.5" />
              {summary.containment_violations} Violations
            </span>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Audit Chain & Fallbacks</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span
              className={`inline-flex items-center gap-1.5 text-sm font-semibold ${
                summary.chain_verification.valid ? 'text-emerald-700' : 'text-red-700'
              }`}
            >
              {summary.chain_verification.valid ? (
                <>
                  <Lock className="w-4 h-4" />
                  Verified
                </>
              ) : (
                <>
                  <AlertTriangle className="w-4 h-4" />
                  Mismatch
                </>
              )}
            </span>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {summary.missing_context_fallbacks} fallbacks
            </span>
          </div>
        </div>
      </div>

      {/* Decisions Table & Filters */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Honeypot Selection Decisions
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Click any row to inspect ML feature contributions, reason codes, context snapshot, and S(h|b,c) math.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search session, decoy, code..."
                className="pl-8 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-600/20 focus:border-sky-600 w-56"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto">
              {(
                [
                  ['all', 'All'],
                  ['reconnaissance', 'Recon'],
                  ['credential_probing', 'Credential'],
                  ['exploitation', 'Exploit'],
                  ['post_compromise', 'Post-Comp'],
                  ['benign', 'Benign'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setStageFilter(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    stageFilter === key
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {filteredDecisions.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm text-slate-600">
              No selection decisions match your current filter or the lab is empty.
            </p>
            <button
              type="button"
              onClick={onRunPipeline}
              disabled={isRunningPipeline}
              className="mt-4 px-4 py-2 text-xs font-medium text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors disabled:opacity-50"
            >
              {isRunningPipeline ? 'Running Pipeline...' : 'Evaluate Existing Sessions'}
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Logged At (UTC)</th>
                  <th className="py-2.5 px-4">Session ID</th>
                  <th className="py-2.5 px-4">Behaviour Estimate</th>
                  <th className="py-2.5 px-4 text-right">Conf</th>
                  <th className="py-2.5 px-4">Selected Decoy</th>
                  <th className="py-2.5 px-4 text-right">Score S</th>
                  <th className="py-2.5 px-4 text-right">Yield</th>
                  <th className="py-2.5 px-4 text-right">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {filteredDecisions.slice(0, 25).map((rec) => {
                  const isSelected = activeDecision?.decision_id === rec.decision_id;
                  const topScore = rec.candidates_ranked[0]?.score;
                  return (
                    <tr
                      key={rec.decision_id}
                      onClick={() => setSelectedDecisionId(rec.decision_id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-sky-50/70' : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                        {rec.logged_at.replace('T', ' ').slice(0, 19)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-800 max-w-[190px] truncate">
                        {rec.session_id}
                      </td>
                      <td
                        className={`py-2.5 px-4 font-medium whitespace-nowrap ${
                          STAGE_TONE[rec.behaviour_profile.stage]
                        }`}
                      >
                        {STAGE_LABEL[rec.behaviour_profile.stage]}
                        {rec.behaviour_profile.anomaly_flagged && (
                          <span className="ml-1.5 text-amber-700 font-normal">· OOD</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-700">
                        {Math.round(rec.behaviour_profile.confidence * 100)}%
                      </td>
                      <td className="py-2.5 px-4 font-mono font-medium text-slate-900 whitespace-nowrap">
                        {rec.selected_decoy}
                        {rec.fallback_used && (
                          <span className="ml-1.5 text-amber-700 font-sans font-normal">
                            · Fallback
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-800">
                        {topScore !== undefined ? topScore.toFixed(3) : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-600">
                        {rec.outcome_metrics
                          ? `${rec.outcome_metrics.useful_events_collected} ev`
                          : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-600">
                        {rec.decision_latency_ms.toFixed(3)} ms
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Explainable Rationale & 6-Stage Pipeline Inspector */}
      {activeDecision && (
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2 pb-4 border-b border-slate-200">
            <div>
              <div className="text-xs text-slate-500 font-mono">
                Decision {activeDecision.decision_id.slice(0, 8)} · Policy v
                {activeDecision.policy_version} · Context v{activeDecision.context_version}
              </div>
              <h3 className="text-base font-semibold text-slate-900 mt-1">
                Explainable Rationale & Pipeline Trace
              </h3>
            </div>
            <div className="text-xs text-slate-600 font-mono tabular-nums">
              w1={activeDecision.weights.w1} · w2={activeDecision.weights.w2} · w3=
              {activeDecision.weights.w3} · w4={activeDecision.weights.w4}
            </div>
          </div>

          {/* 6-Stage Horizontal Trace */}
          <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
            {[
              {
                step: '01. Ingestion',
                val: `${activeSession?.event_count ?? '—'} events`,
                sub: activeSession?.source_pseudonym ?? 'HMAC pseudonym',
              },
              {
                step: '02. Features',
                val: `${activeSession?.features.unique_services ?? '—'} svc · ${activeSession?.features.stage_transitions ?? 0} shifts`,
                sub: `depth ${activeSession?.features.session_depth_score ?? 0}`,
              },
              {
                step: '03. ML Profile',
                val: STAGE_LABEL[activeDecision.behaviour_profile.stage],
                sub: `${Math.round(activeDecision.behaviour_profile.confidence * 100)}% · d=${activeDecision.behaviour_profile.anomaly_distance}`,
              },
              {
                step: '04. Context',
                val: activeDecision.missing_context
                  ? 'Missing Fallback'
                  : `${activeDecision.context_snapshot?.network_zone ?? 'dmz'} (${activeDecision.context_snapshot?.time_window_label ?? 'business'})`,
                sub: `CPU ${Math.round((activeDecision.context_snapshot?.host_cpu_utilization ?? 0) * 100)}% · RAM ${Math.round((activeDecision.context_snapshot?.host_memory_utilization ?? 0) * 100)}%`,
              },
              {
                step: '05. Policy S',
                val: activeDecision.selected_decoy,
                sub: `${activeDecision.candidates_ranked.length} ranked · ${activeDecision.rejected_candidates.length} gated`,
              },
              {
                step: '06. Outcome',
                val: `${activeDecision.outcome_metrics?.estimated_engagement_sec ?? 0}s est.`,
                sub: `${activeDecision.outcome_metrics?.useful_events_collected ?? 0} useful ev`,
              },
            ].map((stage, idx) => (
              <div
                key={stage.step}
                className="p-3 bg-slate-50 rounded-lg border border-slate-200/80"
              >
                <div className="flex items-center justify-between text-slate-500 font-medium">
                  <span>{stage.step}</span>
                  {idx < 5 && (
                    <ChevronRight className="w-3.5 h-3.5 text-slate-400 hidden md:block" />
                  )}
                </div>
                <div className="mt-1.5 font-semibold text-slate-900 truncate">{stage.val}</div>
                <div className="mt-0.5 text-slate-500 font-mono truncate">{stage.sub}</div>
              </div>
            ))}
          </div>

          {/* Rationale Summary + Reason Codes */}
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-2.5">
            <div className="flex items-start gap-3">
              <CheckCircle2 className="w-4 h-4 text-sky-700 mt-0.5 shrink-0" />
              <div className="text-sm text-slate-800 space-y-1">
                <p className="font-medium text-slate-900">{activeDecision.rationale}</p>
                <p className="text-xs text-slate-600">
                  Evidence: {activeDecision.behaviour_profile.evidence.join(' · ')}
                </p>
                <p className="text-xs font-mono text-slate-500">
                  Action: {activeDecision.orchestration_action}
                </p>
              </div>
            </div>
            <div className="pl-7 text-xs font-mono text-slate-600">
              Reason Codes: {(activeDecision.reason_codes || []).join(' · ')}
            </div>
            {(activeDecision.behaviour_profile.detected_attack_types?.length ?? 0) > 0 && (
              <div className="pl-7 text-xs font-mono text-rose-700">
                Detected Attacks:{' '}
                {activeDecision.behaviour_profile.detected_attack_types!.join(', ')}
              </div>
            )}
            {activeDecision.behaviour_profile.missing_data_indicators?.length > 0 && (
              <div className="pl-7 text-xs text-amber-800">
                Missing-Data Indicators:{' '}
                {activeDecision.behaviour_profile.missing_data_indicators.join(', ')}
              </div>
            )}
          </div>

          {/* Ranked Candidates vs Rejected & ML Contributions */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div>
              <h4 className="text-xs font-semibold text-slate-700 mb-3">
                Ranked Candidates — S(h|b,c) = w1·B + w2·C + w3·T − w4·K (ranking score, not probability)
              </h4>
              <div className="space-y-3">
                {activeDecision.candidates_ranked.map((cand, i) => {
                  const isWinner = cand.decoy_id === activeDecision.selected_decoy;
                  const pct = Math.max(0, Math.min(100, Math.round(cand.score * 100)));
                  return (
                    <div
                      key={cand.decoy_id}
                      className={`p-3.5 rounded-lg border ${
                        isWinner ? 'border-sky-300 bg-sky-50/40' : 'border-slate-200 bg-white'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs">
                        <div className="font-medium text-slate-900">
                          {i + 1}. {cand.name}{' '}
                          <span className="font-mono text-slate-500">({cand.decoy_id})</span>
                          {isWinner && (
                            <span className="ml-2 text-sky-700 font-semibold">· Selected</span>
                          )}
                        </div>
                        <span className="font-mono font-semibold tabular-nums text-slate-900">
                          S = {cand.score.toFixed(4)}
                        </span>
                      </div>

                      <div className="mt-2 h-2 w-full bg-slate-100 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            isWinner ? 'bg-sky-700' : 'bg-slate-400'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>

                      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs font-mono tabular-nums text-slate-600">
                        <span>B={cand.breakdown.B.toFixed(2)}</span>
                        <span>C={cand.breakdown.C.toFixed(2)}</span>
                        <span>T={cand.breakdown.T.toFixed(2)}</span>
                        <span>K=-{cand.breakdown.K.toFixed(2)}</span>
                        <span className="text-slate-400 font-sans">Tier: {cand.tier}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="space-y-5">
              <div>
                <h4 className="text-xs font-semibold text-slate-700 mb-3">
                  Rejected Candidates & Guardrail Gates
                </h4>
                {activeDecision.rejected_candidates.length === 0 ? (
                  <div className="p-4 border border-slate-200 rounded-lg text-xs text-slate-500">
                    No candidates were blocked by allowlist, health, egress, CPU/RAM cap, or Scope Gate 5.6.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {activeDecision.rejected_candidates.map((rej) => (
                      <div
                        key={rej.decoy_id}
                        className="p-3.5 border border-amber-200 bg-amber-50/50 rounded-lg text-xs"
                      >
                        <div className="flex items-center justify-between font-medium text-slate-900">
                          <span>
                            {rej.name}{' '}
                            <span className="font-mono text-slate-500">({rej.decoy_id})</span>
                          </span>
                          <span className="font-mono text-amber-800">{rej.reason_code}</span>
                        </div>
                        <p className="mt-1 text-slate-700">{rej.reason}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {activeDecision.behaviour_profile.top_feature_contributions?.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-700 mb-2">
                    Top ML Feature Attributions ({activeDecision.behaviour_profile.model_source})
                  </h4>
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    {activeDecision.behaviour_profile.top_feature_contributions.map((fc) => (
                      <div
                        key={fc.feature}
                        className="p-2.5 bg-slate-50 border border-slate-200/80 rounded-lg flex items-center justify-between"
                      >
                        <div>
                          <div className="font-mono text-slate-800">{fc.feature}</div>
                          <div className="text-slate-500 font-mono tabular-nums">
                            val={fc.value}
                          </div>
                        </div>
                        <span
                          className={`font-mono font-semibold tabular-nums ${
                            fc.impact >= 0 ? 'text-sky-800' : 'text-slate-500'
                          }`}
                        >
                          {fc.impact >= 0 ? '+' : ''}
                          {fc.impact.toFixed(3)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {activeSession && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-700 mb-2">
                    Extracted Session Features (12D Vector + Transitions)
                  </h4>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
                    {[
                      ['Events', activeSession.features.event_count],
                      ['Services', activeSession.features.unique_services],
                      ['Peak 60s', `${activeSession.features.window_events_per_min}/m`],
                      ['Auth Fail', activeSession.features.auth_failure_ratio === null ? 'null' : `${Math.round(activeSession.features.auth_failure_ratio * 100)}%`],
                      ['Exploit Hits', activeSession.features.exploit_pattern_count],
                      ['Cmd Families', activeSession.features.command_family_count],
                      ['Transitions', activeSession.features.stage_transitions],
                      ['Depth Score', activeSession.features.session_depth_score],
                      ['Duration', `${activeSession.features.session_duration_sec}s`],
                      ['DoS Flood', activeSession.features.dos_flood_detected ? 'YES (≥100/m)' : 'No'],
                      [
                        'IDOR Seq',
                        activeSession.features.idor_detected
                          ? `${activeSession.features.idor_template} (×${activeSession.features.idor_sequence_length})`
                          : 'No',
                      ],
                    ].map(([k, v]) => (
                      <div
                        key={String(k)}
                        className="p-2 bg-slate-50 border border-slate-200/80 rounded-lg"
                      >
                        <div className="text-slate-500">{k}</div>
                        <div className="font-mono font-semibold tabular-nums text-slate-900">
                          {String(v)}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
