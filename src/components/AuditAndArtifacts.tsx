import React, { useEffect, useState } from 'react';
import {
  Lock,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Download,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import type {
  AuditChainVerification,
  DecisionRecord,
  QuarantinedRecord,
  ReportComplianceItem,
} from '../types/deception';
import type { PythonArtifactFile } from '../engine/pythonBundle';

interface AuditAndArtifactsProps {
  decisions: DecisionRecord[];
  quarantined: QuarantinedRecord[];
  initialVerification: AuditChainVerification;
  onRefresh: () => Promise<void>;
}

export const AuditAndArtifacts: React.FC<AuditAndArtifactsProps> = ({
  decisions,
  quarantined,
  initialVerification,
  onRefresh,
}) => {
  const [verification, setVerification] = useState<AuditChainVerification>(initialVerification);
  const [tamperMsg, setTamperMsg] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [artifacts, setArtifacts] = useState<PythonArtifactFile[]>([]);
  const [compliance, setCompliance] = useState<ReportComplianceItem[]>([]);
  const [activeArtifactIdx, setActiveArtifactIdx] = useState(0);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    setVerification(initialVerification);
  }, [initialVerification]);

  useEffect(() => {
    fetch('/api/artifacts/python')
      .then((r) => r.json())
      .then((d) => {
        if (Array.isArray(d.files)) setArtifacts(d.files);
      })
      .catch(() => {});
    fetch('/api/compliance')
      .then((r) => r.json())
      .then((d) => {
        if (Array.isArray(d.items)) setCompliance(d.items);
      })
      .catch(() => {});
  }, []);

  const verifyChain = async () => {
    setVerifying(true);
    setTamperMsg(null);
    try {
      const resp = await fetch('/api/audit/verify');
      const data = await resp.json();
      if (resp.ok) setVerification(data);
    } finally {
      setVerifying(false);
    }
  };

  const runTamperSelfTest = async () => {
    const resp = await fetch('/api/audit/tamper-test', { method: 'POST' });
    const data = await resp.json();
    if (resp.ok) {
      setTamperMsg(
        data.valid
          ? 'Self-test requires at least 1 decision record.'
          : `Tamper self-test passed: altered cloned record #${data.tampered_index} and SHA-256 verification immediately flagged mismatch at decision ${String(data.broken_decision_id).slice(0, 8)} (live log untouched).`,
      );
    }
  };

  const resetLab = async (mode: 'seed' | 'empty') => {
    setResetting(true);
    try {
      await fetch('/api/lab/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      await onRefresh();
    } finally {
      setResetting(false);
    }
  };

  const copyContent = async (file: PythonArtifactFile) => {
    await navigator.clipboard.writeText(file.content);
    setCopiedPath(file.path);
    setTimeout(() => setCopiedPath(null), 1800);
  };

  const downloadFile = (file: PythonArtifactFile) => {
    const blob = new Blob([file.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.path.split('/').pop() || 'artifact.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeFile = artifacts[activeArtifactIdx];

  return (
    <div className="space-y-6">
      {/* Hash Chain Verifier & Tamper Self-Test */}
      <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              {verification.valid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-700" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-red-700" />
              )}
              <h2 className="text-base font-semibold text-slate-900">
                01. SHA-256 Hash-Chained Audit Log Integrity
              </h2>
            </div>
            <p className="text-xs text-slate-600 font-mono tabular-nums">
              {verification.valid
                ? `Verified ${verification.total_records} chained record(s) · Zero hash breaks · Checked ${verification.checked_at.slice(0, 19).replace('T', ' ')} UTC`
                : `Hash mismatch detected at index ${verification.broken_at_index} (${verification.broken_decision_id})`}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <button
              type="button"
              onClick={verifyChain}
              disabled={verifying}
              className="px-3.5 py-2 bg-slate-900 hover:bg-slate-800 text-white font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Lock className="w-3.5 h-3.5" />
              {verifying ? 'Verifying...' : 'Verify Chain'}
            </button>

            <button
              type="button"
              onClick={runTamperSelfTest}
              className="px-3.5 py-2 border border-amber-300 bg-amber-50 hover:bg-amber-100 text-amber-900 font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              Test Tamper Detection
            </button>

            <a
              href="/api/audit/export"
              className="px-3.5 py-2 border border-slate-200 hover:bg-slate-50 text-slate-700 font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Export JSONL
            </a>

            <button
              type="button"
              onClick={() => resetLab('seed')}
              disabled={resetting}
              className="px-3.5 py-2 border border-slate-200 hover:bg-slate-50 text-slate-700 font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset Seed
            </button>
          </div>
        </div>

        {tamperMsg && (
          <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-900">
            {tamperMsg}
          </div>
        )}
      </div>

      {/* Report-to-Code Traceability Matrix */}
      {compliance.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200">
            <h3 className="text-sm font-semibold text-slate-900">
              02. Dissertation Stage I Report Compliance Matrix
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Maps every requirement from your attached report PDF directly to working code and honest offline boundaries.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                  <th className="py-2.5 px-4">Report Section</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Modules</th>
                  <th className="py-2.5 px-4">Verification Note</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {compliance.map((item) => (
                  <tr key={item.section} className="hover:bg-slate-50">
                    <td className="py-3 px-4 font-medium text-slate-900 whitespace-nowrap">
                      {item.section}
                    </td>
                    <td
                      className={`py-3 px-4 font-medium whitespace-nowrap ${
                        item.status === 'implemented' ? 'text-emerald-700' : 'text-amber-700'
                      }`}
                    >
                      {item.status === 'implemented' ? 'Implemented' : 'Offline Lab Bundle'}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600">{item.module}</td>
                    <td className="py-3 px-4 text-slate-600 max-w-md">{item.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Chained Audit Ledger */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            03. Chained Audit Ledger (Most Recent 12 Records)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                <th className="py-2.5 px-4">Decision</th>
                <th className="py-2.5 px-4">Selected Decoy</th>
                <th className="py-2.5 px-4">Reason Codes</th>
                <th className="py-2.5 px-4">Prev Hash</th>
                <th className="py-2.5 px-4">Record Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {decisions.slice(0, 12).map((d) => (
                <tr key={d.decision_id} className="hover:bg-slate-50">
                  <td className="py-2.5 px-4 text-slate-800">{d.decision_id.slice(0, 10)}...</td>
                  <td className="py-2.5 px-4 font-semibold text-slate-900">{d.selected_decoy}</td>
                  <td className="py-2.5 px-4 text-slate-600 max-w-xs truncate">
                    {(d.reason_codes || []).join(', ')}
                  </td>
                  <td className="py-2.5 px-4 text-slate-500">{d.prev_hash.slice(0, 12)}...</td>
                  <td className="py-2.5 px-4 text-sky-800">{d.record_hash.slice(0, 12)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Quarantined Malformed Logs */}
      {quarantined.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200">
            <h3 className="text-sm font-semibold text-slate-900">
              04. Quarantined Malformed Input Records ({quarantined.length})
            </h3>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {quarantined.slice(0, 10).map((q) => (
              <div
                key={q.id}
                className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
              >
                <div>
                  <span className="font-semibold text-amber-800">{q.reason}</span>
                  <div className="mt-1 font-mono text-slate-600 break-all">{q.raw_line}</div>
                </div>
                <span className="font-mono text-slate-400 shrink-0">
                  {q.quarantined_at.slice(0, 19).replace('T', ' ')}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Complete Python & Docker Lab Artifacts */}
      {artifacts.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                05. Complete Python & Docker Lab Bundle (LightGBM + Figure 4.2 Modules)
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Also saved directly inside <span className="font-mono">python_lab/</span> in the project workspace.
              </p>
            </div>
            {activeFile && (
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => copyContent(activeFile)}
                  className="px-3 py-1.5 border border-slate-200 hover:bg-slate-50 rounded-lg inline-flex items-center gap-1.5 text-slate-700 font-medium"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {copiedPath === activeFile.path ? 'Copied' : 'Copy Code'}
                </button>
                <button
                  type="button"
                  onClick={() => downloadFile(activeFile)}
                  className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 rounded-lg inline-flex items-center gap-1.5 text-white font-medium"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download File
                </button>
              </div>
            )}
          </div>

          <div className="px-5 pt-3 border-b border-slate-200 flex items-center gap-1 overflow-x-auto bg-slate-50">
            {artifacts.map((file, idx) => (
              <button
                key={file.path}
                type="button"
                onClick={() => setActiveArtifactIdx(idx)}
                className={`px-3 py-2 text-xs font-mono border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                  idx === activeArtifactIdx
                    ? 'border-sky-700 text-sky-800 font-semibold bg-white rounded-t-md'
                    : 'border-transparent text-slate-600 hover:text-slate-900'
                }`}
              >
                {file.path}
              </button>
            ))}
          </div>

          {activeFile && (
            <div className="p-5 space-y-3">
              <div className="text-xs text-slate-600">{activeFile.description}</div>
              <pre className="p-4 bg-slate-950 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed">
                <code>{activeFile.content}</code>
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
