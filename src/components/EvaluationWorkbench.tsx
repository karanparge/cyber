import React, { useEffect, useState } from 'react';
import { BarChart3, Download, Play, ShieldCheck } from 'lucide-react';
import type {
  BehaviourStage,
  EvaluationReport,
  PolicyConfig,
  ProfilerMode,
} from '../types/deception';

interface EvaluationWorkbenchProps {
  policyConfig: PolicyConfig;
}

const STAGE_SHORT: Record<BehaviourStage, string> = {
  reconnaissance: 'Recon',
  credential_probing: 'Cred',
  exploitation: 'Exploit',
  post_compromise: 'Post',
  benign: 'Benign',
  unknown: 'Unk',
};

export const EvaluationWorkbench: React.FC<EvaluationWorkbenchProps> = ({ policyConfig }) => {
  const [split, setSplit] = useState<'held_out' | 'all'>('held_out');
  const [profilerMode, setProfilerMode] = useState<ProfilerMode>(policyConfig.profiler_mode);
  const [trials, setTrials] = useState<number>(5);
  const [report, setReport] = useState<EvaluationReport | null>(null);
  const [isRunning, setIsRunning] = useState(false);

  const runEvaluation = async () => {
    setIsRunning(true);
    try {
      const resp = await fetch('/api/evaluation/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          split,
          profilerMode,
          trialsPerScenario: trials,
          weights: policyConfig.weights,
        }),
      });
      const data = await resp.json();
      if (resp.ok) setReport(data);
    } finally {
      setIsRunning(false);
    }
  };

  useEffect(() => {
    runEvaluation();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const csvUrl = `/api/evaluation/csv?split=${split}&profilerMode=${profilerMode}`;
  const maxMatrixVal = report ? Math.max(1, ...report.confusion_matrix.matrix.flat()) : 1;

  return (
    <div className="space-y-6">
      {/* Controls */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Baselines (B1–B4), Ablation Study & ML Profiler Comparison
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Independently authored Suitability Rubric with Wilson 95% CIs · Weights: w1=
            {policyConfig.weights.w1}, w2={policyConfig.weights.w2}, w3={policyConfig.weights.w3},
            w4={policyConfig.weights.w4}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <select
            value={split}
            onChange={(e) => setSplit(e.target.value as 'held_out' | 'all')}
            className="px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
          >
            <option value="held_out">Held-Out Test Split (12 Families)</option>
            <option value="all">Validation + Held-Out (16 Families)</option>
          </select>

          <select
            value={profilerMode}
            onChange={(e) => setProfilerMode(e.target.value as ProfilerMode)}
            className="px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
          >
            <option value="gbdt_lightgbm_v1">Trained GBDT / LightGBM-style</option>
            <option value="logreg_ml_v1">Trained Multinomial LogReg</option>
            <option value="rule_engine_v1">Rule Engine Baseline</option>
          </select>

          <label className="inline-flex items-center gap-1.5 text-slate-700">
            <span>Trials:</span>
            <input
              type="number"
              min={1}
              max={20}
              value={trials}
              onChange={(e) => setTrials(Number(e.target.value))}
              className="w-14 px-2 py-1.5 bg-slate-50 border border-slate-200 rounded-lg font-mono tabular-nums"
            />
          </label>

          <button
            type="button"
            onClick={runEvaluation}
            disabled={isRunning}
            className="px-4 py-2 bg-sky-700 hover:bg-sky-800 text-white font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {isRunning ? 'Running...' : 'Run Benchmark'}
          </button>

          <a
            href={csvUrl}
            className="px-3.5 py-2 border border-slate-200 hover:bg-slate-50 text-slate-700 font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </a>
        </div>
      </div>

      {report && (
        <>
          {/* Leakage Verification Banner */}
          <div className="bg-white border border-slate-200 rounded-xl px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-2 text-emerald-800 font-medium">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>
                Leakage Guard Verified: {report.leakage_check.validation_families} validation
                families and {report.leakage_check.held_out_families} held-out families ·{' '}
                {report.leakage_check.overlap_count} overlap
              </span>
            </div>
            <span className="font-mono text-slate-500">
              Generated {report.generated_at.slice(0, 19).replace('T', ' ')} UTC
            </span>
          </div>

          {/* 01. Comparative Policy Metrics */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200 flex items-center gap-2">
              <BarChart3 className="w-4 h-4 text-sky-700" />
              <h3 className="text-sm font-semibold text-slate-900">
                01. Policy & Ablation Metrics (with Wilson 95% CI, Engagement & Cost)
              </h3>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                    <th className="py-2.5 px-4">Variant</th>
                    <th className="py-2.5 px-4 text-right">Accuracy (95% CI)</th>
                    <th className="py-2.5 px-4 text-right">Macro-F1</th>
                    <th className="py-2.5 px-4 text-right">Avg Engage</th>
                    <th className="py-2.5 px-4 text-right">Useful Ev</th>
                    <th className="py-2.5 px-4 text-right">Avg Cost</th>
                    <th className="py-2.5 px-4 text-right">Med / P95 Lat</th>
                    <th className="py-2.5 px-4 text-right">Violations</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.summaries.map((row) => {
                    const isProposed = row.policy === 'P_Proposed_Context_Aware';
                    return (
                      <tr
                        key={row.policy}
                        className={isProposed ? 'bg-sky-50/50 font-medium' : 'hover:bg-slate-50'}
                      >
                        <td className="py-3 px-4 text-slate-900 whitespace-nowrap">{row.label}</td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900 whitespace-nowrap">
                          {row.selection_accuracy_pct.toFixed(1)}% ({row.correct_count}/
                          {row.total_count}) [{row.ci_95_low_pct}–{row.ci_95_high_pct}%]
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                          {row.macro_f1_pct !== null ? `${row.macro_f1_pct.toFixed(1)}%` : 'N/A'}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                          {row.avg_engagement_sec.toFixed(1)}s
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                          {row.avg_useful_events.toFixed(1)}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                          {row.avg_resource_cost.toFixed(2)}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600 whitespace-nowrap">
                          {row.median_latency_ms.toFixed(3)} / {row.p95_latency_ms.toFixed(3)} ms
                        </td>
                        <td
                          className={`py-3 px-4 text-right font-mono tabular-nums ${
                            row.containment_violations > 0
                              ? 'text-red-700 font-semibold'
                              : 'text-emerald-700'
                          }`}
                        >
                          {row.containment_violations}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* 02. 3-Way Profiler Ablation */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900">
                02. Profiler Ablation: Rule Engine vs. Trained Logistic Regression vs. Trained GBDT
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                    <th className="py-2.5 px-4">Behaviour Profiler</th>
                    <th className="py-2.5 px-4 text-right">Stage Acc</th>
                    <th className="py-2.5 px-4 text-right">Macro-F1</th>
                    <th className="py-2.5 px-4 text-right">Policy (P) Acc</th>
                    <th className="py-2.5 px-4 text-right">False Selection Rate</th>
                    <th className="py-2.5 px-4 text-right">Avg Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.profiler_ablation.map((p) => (
                    <tr
                      key={p.profiler_mode}
                      className={
                        p.profiler_mode === report.profiler_mode
                          ? 'bg-sky-50/50 font-medium'
                          : 'hover:bg-slate-50'
                      }
                    >
                      <td className="py-2.5 px-4 text-slate-900">{p.label}</td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-900">
                        {p.stage_accuracy_pct.toFixed(1)}%
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-900">
                        {p.macro_f1_pct.toFixed(1)}%
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-900">
                        {p.proposed_selection_acc_pct.toFixed(1)}%
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-700">
                        {p.false_selection_rate_pct.toFixed(1)}%
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-600">
                        {p.avg_confidence_pct.toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* 03. Per-Class Metrics + Confusion Matrix Heatmap */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900">
                03. Per-Class Precision / Recall / F1 ({report.profiler_mode})
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 font-medium">
                      <th className="py-2 pr-3">Stage</th>
                      <th className="py-2 px-3 text-right">Support</th>
                      <th className="py-2 px-3 text-right">Precision</th>
                      <th className="py-2 px-3 text-right">Recall</th>
                      <th className="py-2 pl-3 text-right">F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {report.per_class_metrics
                      .filter((m) => m.support > 0)
                      .map((m) => (
                        <tr key={m.stage}>
                          <td className="py-2 pr-3 font-mono text-slate-800">{m.stage}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-600">
                            {m.support}
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-800">
                            {m.precision.toFixed(1)}%
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-800">
                            {m.recall.toFixed(1)}%
                          </td>
                          <td className="py-2 pl-3 text-right font-mono tabular-nums font-medium text-slate-900">
                            {m.f1.toFixed(1)}%
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900">
                04. Scenario Confusion Matrix Heatmap
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-xs font-mono tabular-nums">
                  <thead>
                    <tr>
                      <th className="py-2 pr-2 text-left font-sans text-slate-500 font-medium">
                        True \ Pred
                      </th>
                      {report.confusion_matrix.labels.map((lbl) => (
                        <th key={lbl} className="py-2 px-1 text-center text-slate-600 font-medium">
                          {STAGE_SHORT[lbl]}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {report.confusion_matrix.matrix.map((row, rIdx) => (
                      <tr key={report.confusion_matrix.labels[rIdx]}>
                        <td className="py-1.5 pr-2 font-sans font-medium text-slate-800">
                          {STAGE_SHORT[report.confusion_matrix.labels[rIdx]]}
                        </td>
                        {row.map((val, cIdx) => {
                          const isDiag = rIdx === cIdx;
                          const intensity = val / maxMatrixVal;
                          const bg =
                            val === 0
                              ? 'bg-slate-50 text-slate-300'
                              : isDiag
                                ? intensity > 0.5
                                  ? 'bg-sky-700 text-white font-semibold'
                                  : 'bg-sky-200 text-sky-950 font-semibold'
                                : 'bg-amber-100 text-amber-900';
                          return (
                            <td
                              key={cIdx}
                              className={`py-2 px-2 text-center border border-white ${bg}`}
                            >
                              {val}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* 05. Per-Scenario Rubric Matrix */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900">
                05. Per-Scenario Predictions vs. Suitability Rubric
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Compare where static, naive rules, and single-factor ablations diverge across
                benchmark-aligned scenarios.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                    <th className="py-2.5 px-4">Scenario</th>
                    <th className="py-2.5 px-4">Source</th>
                    <th className="py-2.5 px-4">Rubric Decoy</th>
                    <th className="py-2.5 px-4">B1 Static</th>
                    <th className="py-2.5 px-4">B2 Rules</th>
                    <th className="py-2.5 px-4">B3 Beh-Only</th>
                    <th className="py-2.5 px-4">B4 Ctx-Only</th>
                    <th className="py-2.5 px-4">P Proposed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono">
                  {report.scenario_rows.map((row) => {
                    const renderCell = (key: string) => {
                      const val = row.predictions[key];
                      const match = val === row.expected_decoy;
                      return (
                        <td
                          className={`py-2.5 px-4 ${
                            match ? 'text-emerald-700 font-medium' : 'text-rose-700'
                          }`}
                        >
                          {val}
                        </td>
                      );
                    };
                    return (
                      <tr key={row.scenario_id} className="hover:bg-slate-50">
                        <td className="py-2.5 px-4 font-sans text-slate-900">
                          {row.scenario_name}
                        </td>
                        <td className="py-2.5 px-4 font-sans text-slate-500 whitespace-nowrap">
                          {row.source_benchmark}
                        </td>
                        <td className="py-2.5 px-4 font-semibold text-slate-900">
                          {row.expected_decoy}
                        </td>
                        {renderCell('B1_Static')}
                        {renderCell('B2_Simple_Rules')}
                        {renderCell('B3_Behaviour_Only')}
                        {renderCell('B4_Context_Only')}
                        {renderCell('P_Proposed_Context_Aware')}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
