import React, { useState } from 'react';
import { Play, Send, FileCode2, ShieldAlert, CheckCircle2 } from 'lucide-react';
import type { DecisionRecord, QuarantinedRecord } from '../types/deception';

interface TrafficProbeLabProps {
  sampleJsonl: string;
  quarantined: QuarantinedRecord[];
  onRefresh: () => Promise<void>;
}

const STAGE_PRESETS = [
  {
    id: 'reconnaissance',
    title: 'Stage 1: Reconnaissance Sweep',
    tool: 'Nmap Localhost Simulation · 127.0.0.1',
    desc: 'Sweeps ports 2121, 2222, 8080, 8888 and enumerates HTTP metadata paths.',
    expected: 'Profile: reconnaissance → OpenCanary Low',
  },
  {
    id: 'credential_probing',
    title: 'Stage 2: Credential Probing',
    tool: 'Cowrie SSH Dictionary Simulation · 127.0.0.1',
    desc: 'Generates 8 rapid failed SSH authentication attempts against Cowrie.',
    expected: 'Profile: credential_probing → Cowrie SSH',
  },
  {
    id: 'exploitation',
    title: 'Stage 3: Web API Exploitation',
    tool: 'OWASP SQLi / Traversal / XSS Probes · 127.0.0.1',
    desc: 'Sends synthetic SQL injection, ../../etc/passwd traversal, and XSS payloads.',
    expected: 'Profile: exploitation → Vulnerable Web API',
  },
  {
    id: 'nosql_injection',
    title: 'Attack: NoSQL Injection',
    tool: 'MongoDB Operator Probes · 127.0.0.1',
    desc: 'Sends synthetic $ne, $gt, $where, and $regex filter payloads against auth and search APIs.',
    expected: 'Detected: nosql_injection → Vulnerable Web API',
  },
  {
    id: 'ssrf',
    title: 'Attack: SSRF',
    tool: 'Internal / Metadata Fetch Probes · 127.0.0.1',
    desc: 'Attempts URL fetches targeting localhost, 127.0.0.1, 169.254.169.254, file://, and gopher://.',
    expected: 'Detected: ssrf → Vulnerable Web API',
  },
  {
    id: 'xxe',
    title: 'Attack: XXE',
    tool: 'XML External Entity Probes · 127.0.0.1',
    desc: 'Submits XML payloads containing <!DOCTYPE, <!ENTITY, and SYSTEM "file:// references.',
    expected: 'Detected: xxe → Vulnerable Web API',
  },
  {
    id: 'dos_flood',
    title: 'Attack: DoS / Request Flood',
    tool: 'High-Rate Burst (>100 req/min) · 127.0.0.1',
    desc: 'Sends a rapid 32-request burst (~128 req/min) exceeding the 100 req/min flood threshold.',
    expected: 'Detected: dos_flood (≥100 req/min) → Vulnerable Web API',
  },
  {
    id: 'idor',
    title: 'Attack: IDOR Enumeration',
    tool: 'Incrementing Path IDs · 127.0.0.1',
    desc: 'Requests /api/users/101 through /api/users/105 (3+ sequential IDs on the same path template).',
    expected: 'Detected: idor → Vulnerable Web API',
  },
  {
    id: 'post_compromise',
    title: 'Stage 4: Post-Compromise Shell',
    tool: 'Cowrie Interactive Shell Commands · 127.0.0.1',
    desc: 'Simulates post-auth shell commands across discovery, file enum, and priv-esc.',
    expected: 'Profile: post_compromise → Cowrie (or KVM VM if gated on)',
  },
  {
    id: 'multi_stage',
    title: 'Multi-Stage: Recon → Cred → Shell',
    tool: 'Kill-Chain Transition Sequence · 127.0.0.1',
    desc: 'Triggers port sweep, failed logins, SQLi probe, and shell commands in one session to exercise tactic transition tracking.',
    expected: 'Transitions: 3+ shifts → Escalated telemetry',
  },
  {
    id: 'benign',
    title: 'Stage 5: Benign Admin Health Poll',
    tool: 'Routine /health Check Polling · 127.0.0.1',
    desc: 'Sends 3 low-rate normal /health requests to validate false-positive resistance.',
    expected: 'Profile: benign → OpenCanary Low',
  },
  {
    id: 'ambiguous',
    title: 'Edge Case: Ambiguous / Low Signal',
    tool: 'Mixed Single Auth Failure + 2 GETs · 127.0.0.1',
    desc: 'Tests explicit unknown abstention & conservative fallback behavior.',
    expected: 'Profile: unknown → Conservative Low-Interaction',
  },
] as const;

export const TrafficProbeLab: React.FC<TrafficProbeLabProps> = ({
  sampleJsonl,
  quarantined,
  onRefresh,
}) => {
  const [runningPreset, setRunningPreset] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<DecisionRecord | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const [customIp, setCustomIp] = useState('127.0.0.88');
  const [customService, setCustomService] = useState<'http_api' | 'ssh'>('http_api');
  const [customPath, setCustomPath] = useState('/api/users');
  const [customPayload, setCustomPayload] = useState("id=1' OR '1'='1");
  const [customAuth, setCustomAuth] = useState<'none' | 'failed' | 'success'>('none');
  const [customCmd, setCustomCmd] = useState('');
  const [repeatCount, setRepeatCount] = useState(3);
  const [sendingCustom, setSendingCustom] = useState(false);

  const [jsonlInput, setJsonlInput] = useState(sampleJsonl);
  const [sourceFormat, setSourceFormat] = useState<'auto' | 'vuln_api' | 'cowrie' | 'opencanary'>(
    'auto',
  );
  const [ingestingJsonl, setIngestingJsonl] = useState(false);

  const runPreset = async (presetId: string) => {
    setRunningPreset(presetId);
    setStatusBanner(null);
    try {
      const resp = await fetch('/api/probes/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ preset: presetId }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Simulation failed');
      setLastResult(data.latest_decision);
      setStatusBanner(
        `Ingested ${data.accepted_count} synthetic events and logged ${data.decisions_logged} decision.`,
      );
      await onRefresh();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setRunningPreset(null);
    }
  };

  const sendCustomProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    setSendingCustom(true);
    setStatusBanner(null);
    try {
      const resp = await fetch('/api/probes/custom', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source_ip: customIp,
          target_service: customService,
          path: customPath,
          payload: customPayload,
          auth_outcome: customAuth,
          command_input: customCmd,
          repeatCount,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to send custom probe');
      setLastResult(data.latest_decision);
      setStatusBanner(
        `Sent ${data.accepted_count} custom probe event(s) through the live ML pipeline.`,
      );
      await onRefresh();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Custom probe error');
    } finally {
      setSendingCustom(false);
    }
  };

  const ingestRawLogs = async () => {
    setIngestingJsonl(true);
    setStatusBanner(null);
    try {
      const resp = await fetch('/api/events/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonl: jsonlInput, sourceType: sourceFormat }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Ingestion error');
      setStatusBanner(
        `Ingested ${data.accepted_count} valid events · Quarantined ${data.quarantined_count} malformed lines · Skipped ${data.duplicates_skipped} duplicates.`,
      );
      await onRefresh();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Ingestion failed');
    } finally {
      setIngestingJsonl(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-4 flex items-start gap-3">
        <ShieldAlert className="w-4 h-4 text-amber-700 mt-0.5 shrink-0" />
        <p className="text-xs text-slate-700">
          <span className="font-semibold text-slate-900">Mandatory Containment Guardrail:</span>{' '}
          All synthetic probes run strictly inside the isolated localhost simulation (`127.0.0.1`
          range) and source IPs are immediately HMAC-SHA256 pseudonymized before session storage.
        </p>
      </div>

      {statusBanner && (
        <div className="bg-sky-50 border border-sky-200 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 text-xs font-medium text-sky-900">
            <CheckCircle2 className="w-4 h-4 text-sky-700 shrink-0" />
            <span>{statusBanner}</span>
          </div>
          {lastResult && (
            <div className="text-xs font-mono text-sky-900">
              {lastResult.behaviour_profile.stage} → {lastResult.selected_decoy} (
              {lastResult.decision_latency_ms.toFixed(3)} ms)
            </div>
          )}
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="mb-4">
          <h2 className="text-base font-semibold text-slate-900">
            01. Synthetic Traffic Profiles (Stages 1–5, Attack Signatures & Edge Cases)
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Launch realistic decoy telemetry bursts including NoSQLi, SSRF, XXE, DoS/flood, and IDOR to exercise detection and ML profiling.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {STAGE_PRESETS.map((preset) => (
            <div
              key={preset.id}
              className="border border-slate-200 rounded-lg p-4 flex flex-col justify-between gap-4 bg-slate-50/40"
            >
              <div>
                <div className="text-xs text-slate-500">{preset.tool}</div>
                <h3 className="text-sm font-semibold text-slate-900 mt-1">{preset.title}</h3>
                <p className="text-xs text-slate-600 mt-1.5 leading-relaxed">{preset.desc}</p>
                <p className="text-xs font-mono text-slate-700 mt-2">{preset.expected}</p>
              </div>
              <button
                type="button"
                onClick={() => runPreset(preset.id)}
                disabled={runningPreset !== null}
                className="w-full py-2 px-3 bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium rounded-lg inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {runningPreset === preset.id ? 'Simulating...' : 'Send Synthetic Traffic'}
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form
          onSubmit={sendCustomProbe}
          className="bg-white border border-slate-200 rounded-xl p-6 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900">02. Custom Probe Builder</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Craft specific HTTP API or SSH probes to test session accumulation and regex indicators.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="font-medium text-slate-700">Synthetic Source IP</span>
              <input
                type="text"
                value={customIp}
                onChange={(e) => setCustomIp(e.target.value)}
                className="w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg font-mono text-slate-900"
              />
            </label>

            <label className="space-y-1">
              <span className="font-medium text-slate-700">Target Service</span>
              <select
                value={customService}
                onChange={(e) => setCustomService(e.target.value as 'http_api' | 'ssh')}
                className="w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
              >
                <option value="http_api">http_api (Web API Decoy)</option>
                <option value="ssh">ssh (Cowrie SSH Decoy)</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="font-medium text-slate-700">Request Path</span>
              <input
                type="text"
                value={customPath}
                onChange={(e) => setCustomPath(e.target.value)}
                className="w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg font-mono text-slate-900"
              />
            </label>

            <label className="space-y-1">
              <span className="font-medium text-slate-700">Auth Outcome</span>
              <select
                value={customAuth}
                onChange={(e) => setCustomAuth(e.target.value as 'none' | 'failed' | 'success')}
                className="w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
              >
                <option value="none">none</option>
                <option value="failed">failed</option>
                <option value="success">success</option>
              </select>
            </label>
          </div>

          {customService === 'http_api' ? (
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-700">Query / Payload String</span>
              <input
                type="text"
                value={customPayload}
                onChange={(e) => setCustomPayload(e.target.value)}
                placeholder='e.g. {"$ne":""}, http://169.254.169.254, <!ENTITY, SQLi, ../../etc/passwd'
                className="w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg font-mono text-slate-900"
              />
            </label>
          ) : (
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-700">Fake Shell Command Input</span>
              <input
                type="text"
                value={customCmd}
                onChange={(e) => setCustomCmd(e.target.value)}
                placeholder="e.g. whoami, uname -a, wget http://example.invalid"
                className="w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg font-mono text-slate-900"
              />
            </label>
          )}

          <div className="flex items-center justify-between pt-2">
            <label className="flex items-center gap-2 text-xs text-slate-700">
              <span>Burst Repeat:</span>
              <input
                type="number"
                min={1}
                max={20}
                value={repeatCount}
                onChange={(e) => setRepeatCount(Number(e.target.value))}
                className="w-16 px-2 py-1 bg-slate-50 border border-slate-200 rounded-md font-mono tabular-nums text-slate-900"
              />
            </label>

            <button
              type="submit"
              disabled={sendingCustom}
              className="px-4 py-2 bg-sky-700 hover:bg-sky-800 text-white text-xs font-medium rounded-lg inline-flex items-center gap-2 transition-colors disabled:opacity-50"
            >
              <Send className="w-3.5 h-3.5" />
              {sendingCustom ? 'Sending...' : 'Send Custom Probe'}
            </button>
          </div>
        </form>

        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                03. Raw JSONL Log Ingestion & Quarantine
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Tests strict UTC parsing, deduplication, and malformed record quarantine.
              </p>
            </div>
            <select
              value={sourceFormat}
              onChange={(e) =>
                setSourceFormat(e.target.value as 'auto' | 'vuln_api' | 'cowrie' | 'opencanary')
              }
              className="px-2.5 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
            >
              <option value="auto">Auto-Detect</option>
              <option value="vuln_api">Vuln Web API</option>
              <option value="cowrie">Cowrie SSH</option>
              <option value="opencanary">OpenCanary</option>
            </select>
          </div>

          <textarea
            rows={7}
            value={jsonlInput}
            onChange={(e) => setJsonlInput(e.target.value)}
            className="w-full p-3 bg-slate-950 text-slate-100 rounded-lg font-mono text-xs leading-relaxed border border-slate-800 focus:outline-none focus:ring-2 focus:ring-sky-600/30"
          />

          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => setJsonlInput(sampleJsonl)}
              className="text-xs text-slate-600 hover:text-slate-900 underline"
            >
              Restore Sample Batch (includes 2 malformed lines)
            </button>
            <button
              type="button"
              onClick={ingestRawLogs}
              disabled={ingestingJsonl}
              className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium rounded-lg inline-flex items-center gap-2 transition-colors disabled:opacity-50"
            >
              <FileCode2 className="w-3.5 h-3.5" />
              {ingestingJsonl ? 'Ingesting...' : 'Ingest JSONL Batch'}
            </button>
          </div>

          {quarantined.length > 0 && (
            <div className="pt-2 border-t border-slate-200">
              <div className="text-xs font-semibold text-amber-800 mb-2">
                Recently Quarantined Records ({quarantined.length})
              </div>
              <div className="max-h-28 overflow-y-auto space-y-1.5">
                {quarantined.slice(0, 4).map((q) => (
                  <div
                    key={q.id}
                    className="p-2 bg-amber-50 border border-amber-200 rounded text-xs font-mono text-amber-900 truncate"
                  >
                    [{q.reason}] {q.raw_line}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
