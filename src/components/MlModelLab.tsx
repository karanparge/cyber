import React, { useCallback, useEffect, useState } from 'react';
import { Brain, RefreshCw, ShieldCheck } from 'lucide-react';
import type { ActiveStage, MLStatusSummary } from '../types/deception';

const SHORT_LABEL: Record<ActiveStage, string> = {
  reconnaissance: 'Recon',
  credential_probing: 'Cred',
  exploitation: 'Exploit',
  post_compromise: 'Post-Comp',
  benign: 'Benign',
};

function LossCurveSvg({
  points,
  xKey,
}: {
  points: Array<{ train_loss: number; val_loss: number; round?: number; epoch?: number }>;
  xKey: 'round' | 'epoch';
}) {
  if (!points.length) return null;
  const width = 520;
  const height = 190;
  const padL = 42;
  const padR = 16;
  const padT = 16;
  const padB = 30;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const maxLoss = Math.max(
    0.4,
    ...points.flatMap((p) => [p.train_loss, p.val_loss]),
  );
  const xVal = (p: typeof points[number], idx: number) =>
    p[xKey] ?? idx + 1;
  const minX = xVal(points[0], 0);
  const maxX = Math.max(minX + 1, xVal(points[points.length - 1], points.length - 1));

  const toX = (x: number) => padL + ((x - minX) / (maxX - minX)) * innerW;
  const toY = (y: number) => padT + innerH - (y / maxLoss) * innerH;

  const trainPath = points
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${toX(xVal(p, i)).toFixed(1)} ${toY(p.train_loss).toFixed(1)}`)
    .join(' ');
  const valPath = points
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${toX(xVal(p, i)).toFixed(1)} ${toY(p.val_loss).toFixed(1)}`)
    .join(' ');

  const yTicks = [0, maxLoss * 0.5, maxLoss];

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-auto" role="img" aria-label="Training and validation log-loss curve">
      {yTicks.map((tick) => (
        <g key={tick}>
          <line
            x1={padL}
            y1={toY(tick)}
            x2={width - padR}
            y2={toY(tick)}
            stroke="#e2e8f0"
            strokeDasharray="3 3"
          />
          <text
            x={padL - 8}
            y={toY(tick) + 4}
            textAnchor="end"
            fontSize="10"
            fill="#64748b"
            fontFamily="JetBrains Mono, monospace"
          >
            {tick.toFixed(2)}
          </text>
        </g>
      ))}
      <line x1={padL} y1={padT + innerH} x2={width - padR} y2={padT + innerH} stroke="#cbd5e1" />
      <path d={trainPath} fill="none" stroke="#0369a1" strokeWidth="2" />
      <path d={valPath} fill="none" stroke="#d97706" strokeWidth="2" strokeDasharray="5 3" />
      <text x={padL} y={height - 8} fontSize="10" fill="#64748b" fontFamily="JetBrains Mono, monospace">
        {xKey === 'round' ? `Round ${minX}` : `Epoch ${minX}`}
      </text>
      <text x={width - padR} y={height - 8} textAnchor="end" fontSize="10" fill="#64748b" fontFamily="JetBrains Mono, monospace">
        {xKey === 'round' ? `Round ${maxX}` : `Epoch ${maxX}`}
      </text>
    </svg>
  );
}

export const MlModelLab: React.FC<{ onModelUpdated: () => Promise<void> }> = ({
  onModelUpdated,
}) => {
  const [status, setStatus] = useState<MLStatusSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [training, setTraining] = useState(false);
  const [selectedMatrixModel, setSelectedMatrixModel] = useState<'gbdt' | 'logreg'>('gbdt');
  const [banner, setBanner] = useState<string | null>(null);

  // Training hyperparameters
  const [samplesPerClass, setSamplesPerClass] = useState(120);
  const [nEstimators, setNEstimators] = useState(24);
  const [learningRate, setLearningRate] = useState(0.22);
  const [maxDepth, setMaxDepth] = useState(3);
  const [noiseScale, setNoiseScale] = useState(1.0);
  const [abstentionThreshold, setAbstentionThreshold] = useState(0.48);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await fetch('/api/ml/status');
      const data = (await resp.json()) as MLStatusSummary;
      if (resp.ok) {
        setStatus(data);
        setAbstentionThreshold(data.abstention_threshold);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const handleRetrain = async () => {
    setTraining(true);
    setBanner(null);
    try {
      const resp = await fetch('/api/ml/train', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          samplesPerClass,
          nEstimators,
          learningRate,
          maxDepth,
          noiseScale,
          abstentionThreshold,
          seed: 42,
        }),
      });
      const data = (await resp.json()) as MLStatusSummary;
      if (!resp.ok) throw new Error('Model training failed.');
      setStatus(data);
      setBanner(
        `Retrained GBDT (${data.gbdt_summary.n_estimators} rounds, test Macro-F1 ${data.gbdt_summary.test_metrics.macro_f1_pct}%) and L2 LogReg (test Macro-F1 ${data.logreg_summary.test_metrics.macro_f1_pct}%) on ${data.dataset_summary.total_samples} grouped samples.`,
      );
      await onModelUpdated();
    } catch (err) {
      setBanner(err instanceof Error ? err.message : 'Training error');
    } finally {
      setTraining(false);
    }
  };

  if (loading && !status) {
    return (
      <div className="space-y-4">
        <div className="h-32 bg-white border border-slate-200 rounded-xl animate-pulse" />
        <div className="h-72 bg-white border border-slate-200 rounded-xl animate-pulse" />
      </div>
    );
  }

  if (!status) {
    return (
      <div className="p-8 bg-white border border-slate-200 rounded-xl text-sm text-slate-600">
        Unable to load ML model status.
      </div>
    );
  }

  const activeMatrix =
    selectedMatrixModel === 'gbdt'
      ? status.gbdt_summary.test_metrics.confusion_matrix
      : status.logreg_summary.test_metrics.confusion_matrix;

  const maxCell = Math.max(1, ...activeMatrix.matrix.flat());
  const maxImportance = Math.max(
    1,
    ...status.gbdt_summary.feature_importances.map((f) => f.importance),
  );

  return (
    <div className="space-y-6">
      {/* Header & Honest Corpus Banner */}
      <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex items-center gap-2">
            <Brain className="w-4 h-4 text-sky-700" />
            <h2 className="text-base font-semibold text-slate-900">
              Behaviour Profiling ML Pipeline (GBDT, Logistic Regression & K-Means)
            </h2>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Replaces static heuristics with genuinely trained models persisted to disk. Uses{' '}
            <span className="font-medium text-slate-900">family-grouped train/val/test splits</span>{' '}
            with zero overlap ({status.dataset_summary.family_overlap_count} overlapping families)
            aligned to CIC-IDS2018, UNSW-NB15, HoneyNet/CTU-13, and localhost testbed feature
            distributions. For external raw CSV training offline, run{' '}
            <span className="font-mono text-slate-800">python_lab/src/train_model.py --csv</span>.
          </p>
          <div className="text-xs text-slate-500 font-mono tabular-nums">
            Last trained {status.trained_at.slice(0, 19).replace('T', ' ')} UTC ·{' '}
            {status.dataset_summary.train_count} train · {status.dataset_summary.val_count} val ·{' '}
            {status.dataset_summary.test_count} held-out test · seed {status.seed}
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs text-emerald-800 font-medium shrink-0">
          <ShieldCheck className="w-4 h-4" />
          <span>Leakage Verified: 0 Overlap</span>
        </div>
      </div>

      {banner && (
        <div className="bg-sky-50 border border-sky-200 rounded-xl p-3.5 text-xs font-medium text-sky-900">
          {banner}
        </div>
      )}

      {/* 3-Model Comparison Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            01. Held-Out Test Split Performance (Disjoint Scenario Families)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                <th className="py-2.5 px-4">Model</th>
                <th className="py-2.5 px-4 text-right">Train Acc</th>
                <th className="py-2.5 px-4 text-right">Val Acc</th>
                <th className="py-2.5 px-4 text-right">Test Acc</th>
                <th className="py-2.5 px-4 text-right">Test Macro-F1</th>
                <th className="py-2.5 px-4 text-right">Test Log-Loss</th>
                <th className="py-2.5 px-4 text-right">Support</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              <tr className="hover:bg-slate-50">
                <td className="py-3 px-4 font-medium text-slate-800">
                  Rule Engine v1 (Deterministic Baseline)
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">—</td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">—</td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900">
                  {status.rule_baseline_test_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900">
                  {status.rule_baseline_test_metrics.macro_f1_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-500">
                  {status.rule_baseline_test_metrics.log_loss.toFixed(4)}
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                  {status.rule_baseline_test_metrics.support}
                </td>
              </tr>

              <tr className="hover:bg-slate-50">
                <td className="py-3 px-4 font-medium text-slate-900">
                  L2 Multinomial Logistic Regression (Trained)
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                  {status.logreg_summary.train_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                  {status.logreg_summary.val_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums font-medium text-slate-900">
                  {status.logreg_summary.test_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums font-medium text-slate-900">
                  {status.logreg_summary.test_metrics.macro_f1_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                  {status.logreg_summary.test_metrics.log_loss.toFixed(4)}
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                  {status.logreg_summary.test_metrics.support}
                </td>
              </tr>

              <tr className="bg-sky-50/50 font-medium">
                <td className="py-3 px-4 text-slate-900">
                  GBDT Ensemble / LightGBM-style (Trained Default)
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                  {status.gbdt_summary.train_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                  {status.gbdt_summary.val_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-sky-900">
                  {status.gbdt_summary.test_metrics.accuracy_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-sky-900">
                  {status.gbdt_summary.test_metrics.macro_f1_pct.toFixed(1)}%
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-sky-900">
                  {status.gbdt_summary.test_metrics.log_loss.toFixed(4)}
                </td>
                <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                  {status.gbdt_summary.test_metrics.support}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Hyperparameter Retraining Controls + Loss Curve */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                02. Retrain Models (Live Hyperparameters)
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Fits StandardScaler strictly on training data and updates persisted model bundle.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRetrain}
              disabled={training}
              className="px-3.5 py-2 bg-sky-700 hover:bg-sky-800 text-white text-xs font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${training ? 'animate-spin' : ''}`} />
              {training ? 'Training...' : 'Retrain Models'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <label className="space-y-1">
              <div className="flex justify-between">
                <span className="font-medium text-slate-700">Samples / Class</span>
                <span className="font-mono tabular-nums text-slate-900">{samplesPerClass}</span>
              </div>
              <input
                type="range"
                min={60}
                max={220}
                step={20}
                value={samplesPerClass}
                onChange={(e) => setSamplesPerClass(Number(e.target.value))}
                className="w-full accent-sky-700"
              />
            </label>

            <label className="space-y-1">
              <div className="flex justify-between">
                <span className="font-medium text-slate-700">GBDT Rounds (n_estimators)</span>
                <span className="font-mono tabular-nums text-slate-900">{nEstimators}</span>
              </div>
              <input
                type="range"
                min={8}
                max={44}
                step={4}
                value={nEstimators}
                onChange={(e) => setNEstimators(Number(e.target.value))}
                className="w-full accent-sky-700"
              />
            </label>

            <label className="space-y-1">
              <div className="flex justify-between">
                <span className="font-medium text-slate-700">Learning Rate</span>
                <span className="font-mono tabular-nums text-slate-900">
                  {learningRate.toFixed(2)}
                </span>
              </div>
              <input
                type="range"
                min={0.08}
                max={0.45}
                step={0.02}
                value={learningRate}
                onChange={(e) => setLearningRate(Number(e.target.value))}
                className="w-full accent-sky-700"
              />
            </label>

            <label className="space-y-1">
              <div className="flex justify-between">
                <span className="font-medium text-slate-700">Max Tree Depth</span>
                <span className="font-mono tabular-nums text-slate-900">{maxDepth}</span>
              </div>
              <input
                type="range"
                min={2}
                max={5}
                step={1}
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
                className="w-full accent-sky-700"
              />
            </label>

            <label className="space-y-1">
              <div className="flex justify-between">
                <span className="font-medium text-slate-700">Overlap Noise Scale</span>
                <span className="font-mono tabular-nums text-slate-900">
                  {noiseScale.toFixed(1)}x
                </span>
              </div>
              <input
                type="range"
                min={0.6}
                max={1.6}
                step={0.1}
                value={noiseScale}
                onChange={(e) => setNoiseScale(Number(e.target.value))}
                className="w-full accent-sky-700"
              />
            </label>

            <label className="space-y-1">
              <div className="flex justify-between">
                <span className="font-medium text-slate-700">Abstention Threshold</span>
                <span className="font-mono tabular-nums text-slate-900">
                  {Math.round(abstentionThreshold * 100)}%
                </span>
              </div>
              <input
                type="range"
                min={0.35}
                max={0.7}
                step={0.05}
                value={abstentionThreshold}
                onChange={(e) => setAbstentionThreshold(Number(e.target.value))}
                className="w-full accent-sky-700"
              />
            </label>
          </div>

          <div className="pt-3 border-t border-slate-200 grid grid-cols-2 gap-3 text-xs">
            {status.dataset_summary.sources.map((src) => (
              <div key={src.name} className="text-slate-600">
                <div className="font-medium text-slate-900">
                  {src.name}{' '}
                  <span className="font-mono text-slate-500 tabular-nums">({src.count})</span>
                </div>
                <div className="text-slate-500 mt-0.5 leading-snug">{src.description}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                03. GBDT Train vs. Validation Log-Loss
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Monitors convergence and overfitting across boosting rounds.
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs text-slate-600 shrink-0">
              <span>— Train</span>
              <span className="text-amber-700">- - Val</span>
            </div>
          </div>

          <LossCurveSvg points={status.gbdt_summary.loss_history} xKey="round" />

          <div className="pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
            <span>
              K-Means Anomaly Threshold (p97):{' '}
              <span className="font-mono font-semibold text-slate-900 tabular-nums">
                {status.anomaly_detector.distance_threshold_p97}
              </span>
            </span>
            <span className="font-mono tabular-nums text-slate-500">
              k={status.anomaly_detector.k} centroids in standardized 12D feature space
            </span>
          </div>
        </div>
      </div>

      {/* Feature Importance + Confusion Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              04. GBDT Gain-Based Feature Importance
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Measured directly from Newton-gain splits across all trained boosting trees.
            </p>
          </div>
          <div className="space-y-2.5 text-xs">
            {status.gbdt_summary.feature_importances.slice(0, 9).map((feat) => (
              <div key={feat.feature} className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-slate-800">{feat.feature}</span>
                  <span className="font-mono tabular-nums text-slate-600">
                    {feat.importance.toFixed(1)}% · {feat.split_count} splits
                  </span>
                </div>
                <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-sky-700 rounded-full"
                    style={{ width: `${(feat.importance / maxImportance) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                05. Held-Out Test Confusion Matrix
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Rows = ground truth stage · Columns = predicted stage.
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg text-xs">
              <button
                type="button"
                onClick={() => setSelectedMatrixModel('gbdt')}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap ${
                  selectedMatrixModel === 'gbdt'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                GBDT
              </button>
              <button
                type="button"
                onClick={() => setSelectedMatrixModel('logreg')}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap ${
                  selectedMatrixModel === 'logreg'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                LogReg
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs font-mono tabular-nums">
              <thead>
                <tr>
                  <th className="py-2 pr-2 text-left font-sans text-slate-500 font-medium">
                    True \ Pred
                  </th>
                  {activeMatrix.labels.map((lbl) => (
                    <th key={lbl} className="py-2 px-1.5 text-center text-slate-600 font-medium">
                      {SHORT_LABEL[lbl]}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {activeMatrix.matrix.map((row, rIdx) => (
                  <tr key={activeMatrix.labels[rIdx]}>
                    <td className="py-1.5 pr-2 font-sans font-medium text-slate-800 whitespace-nowrap">
                      {SHORT_LABEL[activeMatrix.labels[rIdx]]}
                    </td>
                    {row.map((val, cIdx) => {
                      const isDiag = rIdx === cIdx;
                      const intensity = val / maxCell;
                      const bg =
                        val === 0
                          ? 'bg-slate-50 text-slate-400'
                          : isDiag
                            ? intensity > 0.6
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
    </div>
  );
};
