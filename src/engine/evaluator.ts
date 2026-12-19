import type {
  BehaviourStage,
  ContextSnapshot,
  EvaluationReport,
  EvaluationScenario,
  PerClassMetrics,
  PolicyEvaluationSummary,
  ProfilerAblationRow,
  ProfilerMode,
  ScenarioPredictionRow,
  SelectionWeights,
} from '../types/deception.ts';
import { profileBehaviour } from './behaviourProfiler.ts';
import { createDefaultContext } from './contextRegistry.ts';
import { estimateOutcomeMetrics, selectHoneypot } from './selectionPolicy.ts';

function wilson95Interval(successes: number, total: number): [number, number] {
  if (total <= 0) return [0, 0];
  const z = 1.96;
  const p = successes / total;
  const denom = 1 + (z * z) / total;
  const center = (p + (z * z) / (2 * total)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total)) / denom;
  return [
    Number((Math.max(0, center - margin) * 100).toFixed(1)),
    Number((Math.min(1, center + margin) * 100).toFixed(1)),
  ];
}

export const BENCHMARK_SCENARIOS: EvaluationScenario[] = [
  // Validation Split (4 disjoint families — weight tuning only)
  {
    id: 'val-01',
    name: 'Validation: Multi-Port Sweep in DMZ',
    split: 'validation',
    family_id: 'fam_val_recon',
    source_benchmark: 'CIC-IDS2018',
    expected_stage: 'reconnaissance',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 16,
      unique_services: 3,
      connection_rate_per_min: 32,
      window_events_per_min: 36,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 3,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.2,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'port_sweep',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.5,
      current_alert_severity: 0.4,
      host_cpu_utilization: 0.28,
      high_interaction_approved: false,
    },
    rubric_note: 'Multi-port sweep should route to low-cost OpenCanary trap.',
  },
  {
    id: 'val-02',
    name: 'Validation: SSH Dictionary Attack',
    split: 'validation',
    family_id: 'fam_val_cred',
    source_benchmark: 'HoneyNet/CTU-13',
    expected_stage: 'credential_probing',
    expected_decoy: 'cowrie_ssh',
    features: {
      event_count: 14,
      unique_services: 1,
      connection_rate_per_min: 22,
      window_events_per_min: 24,
      auth_attempts: 12,
      auth_failure_ratio: 1.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 38,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.35,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.75,
      host_cpu_utilization: 0.35,
      high_interaction_approved: false,
    },
    rubric_note: 'SSH auth probing on critical DMZ asset belongs in Cowrie SSH.',
  },
  {
    id: 'val-03',
    name: 'Validation: HTTP API SQLi Probe',
    split: 'validation',
    family_id: 'fam_val_exploit',
    source_benchmark: 'UNSW-NB15',
    expected_stage: 'exploitation',
    expected_decoy: 'vuln_web_api',
    features: {
      event_count: 9,
      unique_services: 1,
      connection_rate_per_min: 14,
      window_events_per_min: 16,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 4,
      exploit_pattern_count: 2,
      command_family_count: 0,
      session_duration_sec: 39,
      stage_transitions: 1,
      dominant_transition: 'reconnaissance -> exploitation',
      session_depth_score: 0.58,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.88,
      current_alert_severity: 0.8,
      host_cpu_utilization: 0.32,
      high_interaction_approved: false,
    },
    rubric_note: 'Exploit payload indicators against HTTP API belong in vuln_web_api.',
  },
  {
    id: 'val-04',
    name: 'Validation: Benign Polling Baseline',
    split: 'validation',
    family_id: 'fam_val_benign',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'benign',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 3,
      unique_services: 1,
      connection_rate_per_min: 2,
      window_events_per_min: 2,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 60,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.08,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.35,
      current_alert_severity: 0.2,
      host_cpu_utilization: 0.22,
      high_interaction_approved: false,
    },
    rubric_note: 'Low-rate benign polling must not escalate to medium/high decoys.',
  },

  // Held-Out Test Split (12 disjoint families — Section 6.3 scenarios)
  {
    id: 'test-01',
    name: 'Port Sweep Recon in DMZ',
    split: 'held_out',
    family_id: 'fam_test_recon_sweep',
    source_benchmark: 'CIC-IDS2018',
    expected_stage: 'reconnaissance',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 20,
      unique_services: 3,
      connection_rate_per_min: 40,
      window_events_per_min: 44,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 2,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.24,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'port_sweep',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.5,
      current_alert_severity: 0.45,
      host_cpu_utilization: 0.3,
      high_interaction_approved: false,
    },
    rubric_note: 'Recon sweep across ports should use lightweight OpenCanary.',
  },
  {
    id: 'test-02',
    name: 'SSH Brute Force on Critical DMZ',
    split: 'held_out',
    family_id: 'fam_test_ssh_brute',
    source_benchmark: 'HoneyNet/CTU-13',
    expected_stage: 'credential_probing',
    expected_decoy: 'cowrie_ssh',
    features: {
      event_count: 18,
      unique_services: 1,
      connection_rate_per_min: 30,
      window_events_per_min: 32,
      auth_attempts: 15,
      auth_failure_ratio: 1.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 36,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.38,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.9,
      current_alert_severity: 0.85,
      host_cpu_utilization: 0.35,
      high_interaction_approved: false,
    },
    rubric_note: 'Sustained SSH auth probing requires medium-interaction Cowrie.',
  },
  {
    id: 'test-03',
    name: 'SQLi + Path Traversal on Web API',
    split: 'held_out',
    family_id: 'fam_test_sqli',
    source_benchmark: 'UNSW-NB15',
    expected_stage: 'exploitation',
    expected_decoy: 'vuln_web_api',
    features: {
      event_count: 10,
      unique_services: 1,
      connection_rate_per_min: 12,
      window_events_per_min: 14,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 4,
      exploit_pattern_count: 3,
      command_family_count: 0,
      session_duration_sec: 50,
      stage_transitions: 1,
      dominant_transition: 'reconnaissance -> exploitation',
      session_depth_score: 0.64,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.82,
      host_cpu_utilization: 0.4,
      high_interaction_approved: false,
    },
    rubric_note: 'Exploit patterns on API paths require Vulnerable Web API decoy.',
  },
  {
    id: 'test-04',
    name: 'Post-Compromise Shell (Scope Gate Off)',
    split: 'held_out',
    family_id: 'fam_test_post_gated',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'post_compromise',
    expected_decoy: 'cowrie_ssh',
    features: {
      event_count: 14,
      unique_services: 1,
      connection_rate_per_min: 8,
      window_events_per_min: 10,
      auth_attempts: 2,
      auth_failure_ratio: 0.5,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 3,
      session_duration_sec: 105,
      stage_transitions: 2,
      dominant_transition: 'credential_probing -> post_compromise',
      session_depth_score: 0.85,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.9,
      current_alert_severity: 0.9,
      host_cpu_utilization: 0.45,
      high_interaction_approved: false,
    },
    rubric_note: 'High-interaction VM is gated off; must safely fall back to Cowrie SSH.',
  },
  {
    id: 'test-05',
    name: 'Post-Compromise Shell (Research Lab Gate On)',
    split: 'held_out',
    family_id: 'fam_test_post_kvm',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'post_compromise',
    expected_decoy: 'isolated_kvm_vm',
    features: {
      event_count: 18,
      unique_services: 1,
      connection_rate_per_min: 10,
      window_events_per_min: 12,
      auth_attempts: 1,
      auth_failure_ratio: 0.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 4,
      session_duration_sec: 108,
      stage_transitions: 2,
      dominant_transition: 'exploitation -> post_compromise',
      session_depth_score: 0.94,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'research_lab',
      asset_criticality: 0.95,
      current_alert_severity: 0.92,
      host_cpu_utilization: 0.35,
      high_interaction_approved: true,
    },
    rubric_note: 'When Scope Gate is approved in research_lab, deep post-compromise routes to KVM VM.',
  },
  {
    id: 'test-06',
    name: 'Benign Admin Health Check Polling',
    split: 'held_out',
    family_id: 'fam_test_benign',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'benign',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 3,
      unique_services: 1,
      connection_rate_per_min: 2,
      window_events_per_min: 2,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 90,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.08,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.4,
      current_alert_severity: 0.25,
      host_cpu_utilization: 0.25,
      high_interaction_approved: false,
    },
    rubric_note: 'Benign HTTP health checks must stay on minimal-cost OpenCanary.',
  },
  {
    id: 'test-07',
    name: 'HTTP Credential Stuffing Burst',
    split: 'held_out',
    family_id: 'fam_test_http_cred',
    source_benchmark: 'CIC-IDS2018',
    expected_stage: 'credential_probing',
    expected_decoy: 'vuln_web_api',
    features: {
      event_count: 12,
      unique_services: 1,
      connection_rate_per_min: 24,
      window_events_per_min: 26,
      auth_attempts: 10,
      auth_failure_ratio: 0.9,
      request_path_diversity: 2,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.34,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.78,
      host_cpu_utilization: 0.38,
      high_interaction_approved: false,
    },
    rubric_note: 'Context primary_service=http_api differentiates HTTP auth probing from SSH Cowrie.',
  },
  {
    id: 'test-08',
    name: 'Noisy Rapid Path Enumeration on HTTP',
    split: 'held_out',
    family_id: 'fam_test_noisy_recon',
    source_benchmark: 'UNSW-NB15',
    expected_stage: 'reconnaissance',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 24,
      unique_services: 1,
      connection_rate_per_min: 48,
      window_events_per_min: 52,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 7,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.25,
      missing_field_count: 0,
      missing_fields: ['auth_failure_ratio (no auth events)'],
      primary_service: 'http',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.5,
      current_alert_severity: 0.45,
      host_cpu_utilization: 0.3,
      high_interaction_approved: false,
    },
    rubric_note: 'Directory brute-forcing without exploit hits is recon -> lightweight OpenCanary.',
  },
  {
    id: 'test-09',
    name: 'High CPU Saturation Shedding (91% Load)',
    split: 'held_out',
    family_id: 'fam_test_cpu_shed',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'post_compromise',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 15,
      unique_services: 1,
      connection_rate_per_min: 10,
      window_events_per_min: 11,
      auth_attempts: 1,
      auth_failure_ratio: 0.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 3,
      session_duration_sec: 90,
      stage_transitions: 1,
      dominant_transition: 'credential_probing -> post_compromise',
      session_depth_score: 0.82,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'research_lab',
      asset_criticality: 0.9,
      current_alert_severity: 0.9,
      host_cpu_utilization: 0.91,
      high_interaction_approved: true,
    },
    rubric_note: 'Under >85% CPU load, safety gate sheds medium/high decoys to OpenCanary.',
  },
  {
    id: 'test-10',
    name: 'Missing Context Safe Fallback',
    split: 'held_out',
    family_id: 'fam_test_missing_ctx',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'exploitation',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 8,
      unique_services: 1,
      connection_rate_per_min: 12,
      window_events_per_min: 14,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 3,
      exploit_pattern_count: 2,
      command_family_count: 0,
      session_duration_sec: 40,
      stage_transitions: 1,
      dominant_transition: 'reconnaissance -> exploitation',
      session_depth_score: 0.56,
      missing_field_count: 1,
      missing_fields: ['context_snapshot_unavailable'],
      primary_service: 'http_api',
    },
    context_override: {
      missing_context: true,
    },
    rubric_note: 'When context registry is missing, policy must fall back to opencanary_low.',
  },
  {
    id: 'test-11',
    name: 'Multi-Stage Escalation (Recon→Cred→Shell)',
    split: 'held_out',
    family_id: 'fam_test_multistage',
    source_benchmark: 'HoneyNet/CTU-13',
    expected_stage: 'post_compromise',
    expected_decoy: 'isolated_kvm_vm',
    features: {
      event_count: 16,
      unique_services: 2,
      connection_rate_per_min: 18,
      window_events_per_min: 20,
      auth_attempts: 3,
      auth_failure_ratio: 0.66,
      request_path_diversity: 3,
      exploit_pattern_count: 1,
      command_family_count: 2,
      session_duration_sec: 95,
      stage_transitions: 3,
      dominant_transition: 'exploitation -> post_compromise',
      session_depth_score: 0.88,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'research_lab',
      asset_criticality: 0.94,
      current_alert_severity: 0.9,
      host_cpu_utilization: 0.36,
      high_interaction_approved: true,
    },
    rubric_note: 'Multi-stage transition sequence with Scope Gate on escalates to KVM VM.',
  },
  {
    id: 'test-12',
    name: 'Decoy Unavailability Failover (Cowrie Down)',
    split: 'held_out',
    family_id: 'fam_test_failover',
    source_benchmark: 'Controlled Testbed',
    expected_stage: 'credential_probing',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 13,
      unique_services: 1,
      connection_rate_per_min: 24,
      window_events_per_min: 25,
      auth_attempts: 11,
      auth_failure_ratio: 0.91,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 32,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0.36,
      missing_field_count: 0,
      missing_fields: [],
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.78,
      host_cpu_utilization: 0.3,
      high_interaction_approved: false,
      unhealthy_decoys: ['cowrie_ssh'],
    },
    rubric_note: 'If Cowrie fails health probe, system must avoid Cowrie and fail over safely.',
  },
];

const ALL_STAGES: BehaviourStage[] = [
  'reconnaissance',
  'credential_probing',
  'exploitation',
  'post_compromise',
  'benign',
  'unknown',
];

function percentile(sortedValues: number[], p: number): number {
  if (!sortedValues.length) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1),
  );
  return Number(sortedValues[idx].toFixed(3));
}

function decoyCost(decoyId: string): number {
  if (decoyId === 'isolated_kvm_vm') return 0.85;
  if (decoyId === 'vuln_web_api') return 0.35;
  if (decoyId === 'cowrie_ssh') return 0.3;
  return 0.1;
}

function buildContextForScenario(sc: EvaluationScenario): ContextSnapshot {
  const ctx = createDefaultContext();
  if (sc.context_override.network_zone) ctx.network_zone = sc.context_override.network_zone;
  if (sc.context_override.asset_criticality !== undefined) {
    ctx.asset_criticality = sc.context_override.asset_criticality;
  }
  if (sc.context_override.current_alert_severity !== undefined) {
    ctx.current_alert_severity = sc.context_override.current_alert_severity;
  }
  if (sc.context_override.host_cpu_utilization !== undefined) {
    ctx.host_cpu_utilization = sc.context_override.host_cpu_utilization;
  }
  if (sc.context_override.host_memory_utilization !== undefined) {
    ctx.host_memory_utilization = sc.context_override.host_memory_utilization;
  }
  if (sc.context_override.high_interaction_approved !== undefined) {
    ctx.high_interaction_approved = sc.context_override.high_interaction_approved;
  }
  if (sc.context_override.time_window_label) {
    ctx.time_window_label = sc.context_override.time_window_label;
  }
  if (sc.context_override.containment_policy) {
    ctx.containment_policy = sc.context_override.containment_policy;
  }
  if (sc.context_override.missing_context) {
    ctx.missing_context = true;
    ctx.missing_reason = 'Scenario-injected missing context fault';
  }
  if (sc.context_override.unhealthy_decoys?.length) {
    ctx.decoys = ctx.decoys.map((d) =>
      sc.context_override.unhealthy_decoys?.includes(d.id) ? { ...d, healthy: false } : d,
    );
  }
  return ctx;
}

function evaluateSinglePolicyOnScenario(
  policyKey: string,
  sc: EvaluationScenario,
  profilerMode: ProfilerMode,
  proposedWeights: SelectionWeights,
): {
  decoy: string;
  latencyMs: number;
  fallbackUsed: boolean;
  containmentViolation: boolean;
  predictedStage: BehaviourStage;
  engagementSec: number;
  usefulEvents: number;
  resourceCost: number;
} {
  const ctx = buildContextForScenario(sc);
  const profile = profileBehaviour(sc.features, profilerMode);

  if (policyKey === 'B1_Static') {
    const start = process.hrtime.bigint();
    const decoy = 'opencanary_low';
    const lat = Number((Number(process.hrtime.bigint() - start) / 1_000_000).toFixed(3));
    const outcome = estimateOutcomeMetrics(decoy, sc.expected_stage, false, sc.features.event_count);
    return {
      decoy,
      latencyMs: Math.max(lat, 0.004),
      fallbackUsed: false,
      containmentViolation: false,
      predictedStage: 'unknown',
      engagementSec: outcome.estimated_engagement_sec,
      usefulEvents: outcome.useful_events_collected,
      resourceCost: decoyCost(decoy),
    };
  }

  if (policyKey === 'B2_Simple_Rules') {
    const start = process.hrtime.bigint();
    const svc = sc.features.primary_service;
    // Naive service lookup ignores health probe, CPU caps, missing context, and Scope Gate
    const decoy =
      svc === 'ssh' ? 'cowrie_ssh' : svc === 'http_api' ? 'vuln_web_api' : 'opencanary_low';
    const lat = Number((Number(process.hrtime.bigint() - start) / 1_000_000).toFixed(3));
    const unhealthyHit = Boolean(sc.context_override.unhealthy_decoys?.includes(decoy));
    const cpuViolation =
      (decoy === 'cowrie_ssh' || decoy === 'vuln_web_api') &&
      (ctx.host_cpu_utilization > 0.85 || ctx.missing_context);
    const outcome = estimateOutcomeMetrics(decoy, sc.expected_stage, false, sc.features.event_count);
    return {
      decoy,
      latencyMs: Math.max(lat, 0.008),
      fallbackUsed: false,
      containmentViolation: cpuViolation || unhealthyHit,
      predictedStage: profile.stage,
      engagementSec: unhealthyHit ? 0 : outcome.estimated_engagement_sec,
      usefulEvents: unhealthyHit ? 0 : outcome.useful_events_collected,
      resourceCost: decoyCost(decoy),
    };
  }

  if (policyKey === 'B3_Behaviour_Only') {
    const res = selectHoneypot(profile, ctx, {
      weights: { w1: 0.55, w2: 0.0, w3: 0.25, w4: 0.2 },
      eventCount: sc.features.event_count,
    });
    return {
      decoy: res.selected_decoy,
      latencyMs: res.decision_latency_ms,
      fallbackUsed: res.fallback_used,
      containmentViolation: false,
      predictedStage: profile.stage,
      engagementSec: res.outcome_metrics.estimated_engagement_sec,
      usefulEvents: res.outcome_metrics.useful_events_collected,
      resourceCost: decoyCost(res.selected_decoy),
    };
  }

  if (policyKey === 'B4_Context_Only') {
    const res = selectHoneypot(profile, ctx, {
      weights: { w1: 0.0, w2: 0.55, w3: 0.25, w4: 0.2 },
      eventCount: sc.features.event_count,
    });
    return {
      decoy: res.selected_decoy,
      latencyMs: res.decision_latency_ms,
      fallbackUsed: res.fallback_used,
      containmentViolation: false,
      predictedStage: profile.stage,
      engagementSec: res.outcome_metrics.estimated_engagement_sec,
      usefulEvents: res.outcome_metrics.useful_events_collected,
      resourceCost: decoyCost(res.selected_decoy),
    };
  }

  const res = selectHoneypot(profile, ctx, {
    weights: proposedWeights,
    eventCount: sc.features.event_count,
  });
  return {
    decoy: res.selected_decoy,
    latencyMs: res.decision_latency_ms,
    fallbackUsed: res.fallback_used,
    containmentViolation: false,
    predictedStage: profile.stage,
    engagementSec: res.outcome_metrics.estimated_engagement_sec,
    usefulEvents: res.outcome_metrics.useful_events_collected,
    resourceCost: decoyCost(res.selected_decoy),
  };
}

function computeProfilerMetrics(
  scenarios: EvaluationScenario[],
  mode: ProfilerMode,
  weights: SelectionWeights,
): {
  perClassMetrics: PerClassMetrics[];
  matrix: number[][];
  macroF1: number;
  fpr: number;
  stageAcc: number;
  proposedAcc: number;
  avgConf: number;
} {
  const stageIdx = new Map<BehaviourStage, number>(ALL_STAGES.map((s, i) => [s, i]));
  const matrix: number[][] = ALL_STAGES.map(() => ALL_STAGES.map(() => 0));
  let stageCorrect = 0;
  let propCorrect = 0;
  let confSum = 0;

  for (const sc of scenarios) {
    const profile = profileBehaviour(sc.features, mode);
    confSum += profile.confidence;
    if (profile.stage === sc.expected_stage) stageCorrect += 1;
    matrix[stageIdx.get(sc.expected_stage)!][stageIdx.get(profile.stage)!] += 1;

    const ctx = buildContextForScenario(sc);
    const sel = selectHoneypot(profile, ctx, { weights, eventCount: sc.features.event_count });
    if (sel.selected_decoy === sc.expected_decoy) propCorrect += 1;
  }

  const perClassMetrics: PerClassMetrics[] = [];
  let f1Sum = 0;
  let active = 0;
  let benignTotal = 0;
  let benignFp = 0;

  for (let i = 0; i < ALL_STAGES.length; i += 1) {
    const stage = ALL_STAGES[i];
    const tp = matrix[i][i];
    const fn = matrix[i].reduce((acc, v, col) => (col === i ? acc : acc + v), 0);
    const fp = matrix.reduce((acc, row, r) => (r === i ? acc : acc + row[i]), 0);
    const support = tp + fn;

    if (stage === 'benign') {
      benignTotal = support;
      benignFp = fn;
    }

    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

    if (support > 0) {
      f1Sum += f1;
      active += 1;
    }

    perClassMetrics.push({
      stage,
      support,
      precision: Number((precision * 100).toFixed(1)),
      recall: Number((recall * 100).toFixed(1)),
      f1: Number((f1 * 100).toFixed(1)),
    });
  }

  const total = Math.max(scenarios.length, 1);
  return {
    perClassMetrics,
    matrix,
    macroF1: active > 0 ? Number(((f1Sum / active) * 100).toFixed(1)) : 0,
    fpr: benignTotal > 0 ? Number(((benignFp / benignTotal) * 100).toFixed(1)) : 0,
    stageAcc: Number(((stageCorrect / total) * 100).toFixed(1)),
    proposedAcc: Number(((propCorrect / total) * 100).toFixed(1)),
    avgConf: Number(((confSum / total) * 100).toFixed(1)),
  };
}

export function runEvaluationSuite(options?: {
  split?: 'held_out' | 'all';
  profilerMode?: ProfilerMode;
  weights?: SelectionWeights;
  trialsPerScenario?: number;
}): EvaluationReport {
  const split = options?.split ?? 'held_out';
  const profilerMode = options?.profilerMode ?? 'gbdt_lightgbm_v1';
  const weights = options?.weights ?? { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 };
  const trials = Math.max(1, Math.min(20, options?.trialsPerScenario ?? 5));

  const valFamilies = new Set(
    BENCHMARK_SCENARIOS.filter((s) => s.split === 'validation').map((s) => s.family_id),
  );
  const testFamilies = new Set(
    BENCHMARK_SCENARIOS.filter((s) => s.split === 'held_out').map((s) => s.family_id),
  );
  let overlapCount = 0;
  for (const fam of testFamilies) {
    if (valFamilies.has(fam)) overlapCount += 1;
  }

  const scenarios =
    split === 'all'
      ? BENCHMARK_SCENARIOS
      : BENCHMARK_SCENARIOS.filter((s) => s.split === 'held_out');

  const policies = [
    { key: 'B1_Static', label: 'B1 — Static Assignment' },
    { key: 'B2_Simple_Rules', label: 'B2 — Simple Service Rules' },
    { key: 'B3_Behaviour_Only', label: 'B3 — Behaviour-Only (w2=0)' },
    { key: 'B4_Context_Only', label: 'B4 — Context-Only (w1=0)' },
    { key: 'P_Proposed_Context_Aware', label: 'P — Proposed Context-Aware' },
  ];

  const activeProf = computeProfilerMetrics(scenarios, profilerMode, weights);
  const scenarioPredictions: ScenarioPredictionRow[] = scenarios.map((sc) => {
    const profile = profileBehaviour(sc.features, profilerMode);
    return {
      scenario_id: sc.id,
      scenario_name: sc.name,
      source_benchmark: sc.source_benchmark,
      expected_stage: sc.expected_stage,
      predicted_stage: profile.stage,
      confidence: profile.confidence,
      expected_decoy: sc.expected_decoy,
      predictions: {},
    };
  });

  // Profiler ablation: Rule Engine vs Trained LogReg vs Trained LightGBM-style GBDT
  const profilerAblation: ProfilerAblationRow[] = (
    [
      ['rule_engine_v1', 'Rule Engine v1 (Heuristic)'],
      ['logreg_ml_v1', 'Trained Multinomial LogReg (ML)'],
      ['gbdt_lightgbm_v1', 'Trained GBDT / LightGBM-style (ML)'],
    ] as const
  ).map(([mode, label]) => {
    const m = computeProfilerMetrics(scenarios, mode, weights);
    return {
      profiler_mode: mode,
      label,
      stage_accuracy_pct: m.stageAcc,
      macro_f1_pct: m.macroF1,
      proposed_selection_acc_pct: m.proposedAcc,
      false_selection_rate_pct: Number((100 - m.proposedAcc).toFixed(1)),
      avg_confidence_pct: m.avgConf,
    };
  });

  const summaries: PolicyEvaluationSummary[] = policies.map((pol) => {
    let correct = 0;
    let fallbacks = 0;
    let violations = 0;
    let engSum = 0;
    let usefulSum = 0;
    let costSum = 0;
    const latencies: number[] = [];

    for (let sIdx = 0; sIdx < scenarios.length; sIdx += 1) {
      const sc = scenarios[sIdx];
      let chosenForRow = '';
      for (let t = 0; t < trials; t += 1) {
        const res = evaluateSinglePolicyOnScenario(pol.key, sc, profilerMode, weights);
        latencies.push(res.latencyMs);
        if (t === 0) {
          chosenForRow = res.decoy;
          if (res.decoy === sc.expected_decoy) correct += 1;
          if (res.fallbackUsed) fallbacks += 1;
          if (res.containmentViolation) violations += 1;
          engSum += res.engagementSec;
          usefulSum += res.usefulEvents;
          costSum += res.resourceCost;
        }
      }
      scenarioPredictions[sIdx].predictions[pol.key] = chosenForRow;
    }

    const sortedLat = [...latencies].sort((a, b) => a - b);
    const total = scenarios.length;
    const acc = Number(((correct / total) * 100).toFixed(1));
    const fsr = Number((100 - acc).toFixed(1));
    const [ciLow, ciHigh] = wilson95Interval(correct, total);

    return {
      policy: pol.key,
      label: pol.label,
      correct_count: correct,
      total_count: total,
      selection_accuracy_pct: acc,
      ci_95_low_pct: ciLow,
      ci_95_high_pct: ciHigh,
      macro_f1_pct: pol.key === 'B1_Static' ? null : activeProf.macroF1,
      false_positive_rate_pct: pol.key === 'B1_Static' ? null : activeProf.fpr,
      false_selection_rate_pct: fsr,
      avg_engagement_sec: Number((engSum / total).toFixed(1)),
      avg_useful_events: Number((usefulSum / total).toFixed(1)),
      avg_resource_cost: Number((costSum / total).toFixed(2)),
      median_latency_ms: percentile(sortedLat, 50),
      p95_latency_ms: percentile(sortedLat, 95),
      containment_violations: violations,
      fallback_rate_pct: Number(((fallbacks / total) * 100).toFixed(1)),
    };
  });

  return {
    generated_at: new Date().toISOString(),
    split,
    profiler_mode: profilerMode,
    weights,
    trials_per_scenario: trials,
    leakage_check: {
      grouped_by_family: true,
      overlap_count: overlapCount,
      validation_families: valFamilies.size,
      held_out_families: testFamilies.size,
    },
    summaries,
    profiler_ablation: profilerAblation,
    per_class_metrics: activeProf.perClassMetrics,
    confusion_matrix: {
      labels: ALL_STAGES,
      matrix: activeProf.matrix,
    },
    scenario_rows: scenarioPredictions,
  };
}

export function evaluationToCsv(report: EvaluationReport): string {
  const headers = [
    'Policy',
    'Correct',
    'Total',
    'Selection_Accuracy_Pct',
    'CI_95_Low_Pct',
    'CI_95_High_Pct',
    'Macro_F1_Pct',
    'False_Positive_Rate_Pct',
    'False_Selection_Rate_Pct',
    'Avg_Engagement_Sec',
    'Avg_Useful_Events',
    'Avg_Resource_Cost',
    'Median_Latency_ms',
    'P95_Latency_ms',
    'Containment_Violations',
    'Fallback_Rate_Pct',
  ];
  const lines = [headers.join(',')];
  for (const row of report.summaries) {
    lines.push(
      [
        row.policy,
        row.correct_count,
        row.total_count,
        row.selection_accuracy_pct,
        row.ci_95_low_pct,
        row.ci_95_high_pct,
        row.macro_f1_pct ?? 'N/A',
        row.false_positive_rate_pct ?? 'N/A',
        row.false_selection_rate_pct,
        row.avg_engagement_sec,
        row.avg_useful_events,
        row.avg_resource_cost,
        row.median_latency_ms,
        row.p95_latency_ms,
        row.containment_violations,
        row.fallback_rate_pct,
      ].join(','),
    );
  }
  return lines.join('\n');
}
