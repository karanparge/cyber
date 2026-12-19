import type {
  BehaviourProfile,
  BehaviourStage,
  CandidateEvaluation,
  ContextSnapshot,
  ContextSnapshotSummary,
  DecoyDefinition,
  ExecutionMode,
  OutcomeMetrics,
  RejectedCandidate,
  SelectionDecision,
  SelectionWeights,
} from '../types/deception.ts';
import { resolveEffectiveContext } from './contextRegistry.ts';

export const POLICY_VERSION = '2026.3-ml-context-aware';

export const BEHAVIOUR_FIT_MATRIX: Record<string, Record<BehaviourStage, number>> = {
  opencanary_low: {
    reconnaissance: 0.92,
    credential_probing: 0.45,
    exploitation: 0.25,
    post_compromise: 0.15,
    benign: 0.88,
    unknown: 0.72,
  },
  cowrie_ssh: {
    reconnaissance: 0.4,
    credential_probing: 0.95,
    exploitation: 0.55,
    post_compromise: 0.9,
    benign: 0.28,
    unknown: 0.48,
  },
  vuln_web_api: {
    reconnaissance: 0.5,
    credential_probing: 0.62,
    exploitation: 0.95,
    post_compromise: 0.45,
    benign: 0.34,
    unknown: 0.5,
  },
  isolated_kvm_vm: {
    reconnaissance: 0.2,
    credential_probing: 0.6,
    exploitation: 0.82,
    post_compromise: 0.98,
    benign: 0.05,
    unknown: 0.25,
  },
};

export function normalizeWeights(weights: SelectionWeights): SelectionWeights {
  const sum =
    Math.abs(weights.w1) + Math.abs(weights.w2) + Math.abs(weights.w3) + Math.abs(weights.w4);
  if (sum <= 0) return { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 };
  return {
    w1: Number((weights.w1 / sum).toFixed(4)),
    w2: Number((weights.w2 / sum).toFixed(4)),
    w3: Number((weights.w3 / sum).toFixed(4)),
    w4: Number((weights.w4 / sum).toFixed(4)),
  };
}

export function computeContextRelevance(
  decoy: DecoyDefinition,
  profile: BehaviourProfile,
  context: ContextSnapshot,
): number {
  let score = 0;

  // 1. Zone match (0.35)
  if (decoy.zones.includes(context.network_zone)) {
    score += 0.35;
  }

  // 2. Targeted service match (0.32)
  if (decoy.services.includes(profile.primary_service)) {
    score += 0.32;
  }

  // 3. Asset criticality + alert severity alignment (0.25)
  const criticality = Math.max(0, Math.min(1, context.asset_criticality));
  const alertSeverity = Math.max(0, Math.min(1, context.current_alert_severity));
  const urgency = 0.6 * criticality + 0.4 * alertSeverity;

  if (profile.stage === 'benign') {
    score += decoy.tier === 'low' ? 0.25 : 0.04;
  } else if (decoy.tier === 'medium' || decoy.tier === 'high') {
    score += urgency >= 0.6 ? 0.25 : 0.12;
  } else {
    score += urgency < 0.6 ? 0.24 : 0.1;
  }

  // 4. Time-window & exposed service awareness (0.08)
  if (context.exposed_services.includes(profile.primary_service)) {
    score += 0.04;
  }
  if (context.time_window_label === 'off_hours' && decoy.tier !== 'low' && profile.stage !== 'benign') {
    score += 0.04;
  } else if (context.time_window_label === 'maintenance' && decoy.tier === 'low') {
    score += 0.04;
  }

  return Number(Math.min(score, 1).toFixed(3));
}

function buildContextSummary(ctx: ContextSnapshot): ContextSnapshotSummary {
  return {
    context_version: ctx.context_version,
    network_zone: ctx.network_zone,
    time_window_label: ctx.time_window_label,
    containment_policy: ctx.containment_policy,
    asset_criticality: ctx.asset_criticality,
    current_alert_severity: ctx.current_alert_severity,
    host_cpu_utilization: ctx.host_cpu_utilization,
    host_memory_utilization: ctx.host_memory_utilization,
    high_interaction_approved: ctx.high_interaction_approved,
    missing_context: ctx.missing_context,
  };
}

export function estimateOutcomeMetrics(
  selectedDecoy: string,
  stage: BehaviourStage,
  fallbackUsed: boolean,
  eventCount = 6,
): OutcomeMetrics {
  const fit = BEHAVIOUR_FIT_MATRIX[selectedDecoy]?.[stage] ?? 0.35;
  const tierFactor =
    selectedDecoy === 'isolated_kvm_vm'
      ? 1.55
      : selectedDecoy === 'cowrie_ssh' || selectedDecoy === 'vuln_web_api'
        ? 1.25
        : 0.72;
  const baseEngagement =
    stage === 'post_compromise'
      ? 110
      : stage === 'exploitation'
        ? 72
        : stage === 'credential_probing'
          ? 58
          : stage === 'reconnaissance'
            ? 28
            : 14;
  const estimatedEngagementSec = Number((baseEngagement * fit * tierFactor).toFixed(1));
  const usefulEvents = Math.max(
    1,
    Math.round(Math.max(eventCount, 4) * fit * (tierFactor > 1 ? 1.15 : 0.85)),
  );
  const telemetryYield = Number(
    Math.min(1, fit * 0.65 + (tierFactor / 1.55) * 0.35).toFixed(3),
  );

  return {
    estimated_engagement_sec: estimatedEngagementSec,
    useful_events_collected: usefulEvents,
    telemetry_yield_score: telemetryYield,
    containment_status: fallbackUsed ? 'degraded_fallback' : 'isolated_ok',
  };
}

export function selectHoneypot(
  profile: BehaviourProfile,
  configuredContext: ContextSnapshot,
  options?: {
    weights?: SelectionWeights;
    normalize?: boolean;
    executionMode?: ExecutionMode;
    eventCount?: number;
  },
): SelectionDecision {
  const startHr = process.hrtime.bigint();
  const effectiveContext = resolveEffectiveContext(configuredContext);
  const rawWeights = options?.weights ?? { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 };
  const weights = options?.normalize ? normalizeWeights(rawWeights) : rawWeights;
  const executionMode = options?.executionMode ?? 'recommendation_only';

  const evaluated: CandidateEvaluation[] = [];
  const rejected: RejectedCandidate[] = [];
  const reasonCodes = new Set<string>();

  for (const decoy of effectiveContext.decoys) {
    // Safety Precedence: Gate before Scoring (§4.8 & §5.6)
    if (!decoy.allowlisted) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'allowlist',
        reason_code: 'GATE_ALLOWLIST_DENY',
        reason: 'Not on approved decoy allowlist',
      });
      reasonCodes.add('GATE_ALLOWLIST_DENY');
      continue;
    }

    if (!decoy.healthy) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'health',
        reason_code: 'GATE_HEALTH_FAIL',
        reason: 'Failed decoy health probe',
      });
      reasonCodes.add('GATE_HEALTH_FAIL');
      continue;
    }

    if (!decoy.egress_isolated && effectiveContext.containment_policy === 'strict_egress_deny') {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'egress_policy',
        reason_code: 'GATE_EGRESS_UNISOLATED',
        reason: 'Rejected: decoy egress isolation required under strict_egress_deny policy',
      });
      reasonCodes.add('GATE_EGRESS_UNISOLATED');
      continue;
    }

    if (decoy.tier === 'high' && !effectiveContext.high_interaction_approved) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'scope_gate',
        reason_code: 'GATE_SCOPE_5_6_DENY',
        reason: 'High-interaction option rejected by containment policy (Scope Gate 5.6)',
      });
      reasonCodes.add('GATE_SCOPE_5_6_DENY');
      continue;
    }

    if (
      (decoy.tier === 'high' || decoy.tier === 'medium') &&
      (effectiveContext.host_cpu_utilization > 0.85 ||
        effectiveContext.host_memory_utilization > 0.9)
    ) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'cpu_cap',
        reason_code: 'GATE_RESOURCE_CAP',
        reason: `Rejected due to host resource cap (CPU ${Math.round(effectiveContext.host_cpu_utilization * 100)}%, RAM ${Math.round(effectiveContext.host_memory_utilization * 100)}%)`,
      });
      reasonCodes.add('GATE_RESOURCE_CAP');
      continue;
    }

    if (decoy.tier === 'high' && effectiveContext.host_cpu_utilization > 0.75) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'cpu_cap',
        reason_code: 'GATE_HIGH_TIER_CPU_CAP',
        reason: `High-interaction decoy rejected under host CPU load (${Math.round(effectiveContext.host_cpu_utilization * 100)}% > 75% cap)`,
      });
      reasonCodes.add('GATE_HIGH_TIER_CPU_CAP');
      continue;
    }

    const bScore = BEHAVIOUR_FIT_MATRIX[decoy.id]?.[profile.stage] ?? 0.4;
    const cScore = computeContextRelevance(decoy, profile, effectiveContext);
    const tScore = Number(Math.max(0, Math.min(1, decoy.telemetry_value)).toFixed(3));
    const kScore = Number(Math.max(0, Math.min(1, decoy.cost_risk)).toFixed(3));

    const totalScore = Number(
      (
        weights.w1 * bScore +
        weights.w2 * cScore +
        weights.w3 * tScore -
        weights.w4 * kScore
      ).toFixed(4),
    );

    evaluated.push({
      decoy_id: decoy.id,
      name: decoy.name,
      tier: decoy.tier,
      score: totalScore,
      breakdown: {
        B: bScore,
        C: cScore,
        T: tScore,
        K: kScore,
      },
    });
  }

  evaluated.sort((a, b) => b.score - a.score);
  const elapsedNs = Number(process.hrtime.bigint() - startHr);
  const latencyMs = Number(Math.max(elapsedNs / 1_000_000, 0.005).toFixed(3));

  let selectedDecoy = 'opencanary_low';
  let fallbackUsed = false;
  let fallbackReason: string | undefined;
  let rationale = '';

  const minConf = effectiveContext.min_confidence_threshold ?? 0.5;

  if (effectiveContext.missing_context) {
    fallbackUsed = true;
    fallbackReason = effectiveContext.missing_reason || 'Context snapshot missing';
    selectedDecoy = evaluated[0]?.decoy_id || 'opencanary_low';
    reasonCodes.add('CTX_MISSING_FALLBACK');
    rationale = `Fallback engaged (${fallbackReason}). Assigned ${selectedDecoy} safely with low containment cost.`;
  } else if (!evaluated.length) {
    fallbackUsed = true;
    fallbackReason = 'All candidates rejected by safety/health/resource gates';
    selectedDecoy = 'opencanary_low';
    reasonCodes.add('ALL_CANDIDATES_GATED_FALLBACK');
    rationale =
      'All candidates rejected by allowlist, health, egress, or containment gates; fell back to safe low-interaction default (opencanary_low).';
  } else if (profile.stage === 'unknown' || profile.confidence < minConf) {
    reasonCodes.add('ML_CONF_LOW_ABSTAIN');
    const lowTier = evaluated.find((c) => c.tier === 'low');
    if (lowTier) {
      selectedDecoy = lowTier.decoy_id;
      fallbackUsed = true;
      fallbackReason = `Profile confidence (${profile.confidence.toFixed(2)}) below threshold (${minConf.toFixed(2)}) or stage unknown`;
      rationale = `Profile classified as ${profile.stage} (conf=${profile.confidence.toFixed(2)} < ${minConf.toFixed(2)} threshold). Safe conservative assignment to ${lowTier.name} (S=${lowTier.score.toFixed(3)}).`;
    } else {
      const winner = evaluated[0];
      selectedDecoy = winner.decoy_id;
      rationale = `Profile classified as ${profile.stage} (conf=${profile.confidence.toFixed(2)}); ${winner.name} selected (S=${winner.score.toFixed(3)}).`;
    }
  } else {
    const winner = evaluated[0];
    selectedDecoy = winner.decoy_id;
    reasonCodes.add('FIT_STAGE_MATCH');
    if (winner.breakdown.C >= 0.7) reasonCodes.add('CTX_ZONE_SERVICE_ALIGN');
    if (profile.anomaly_flagged) reasonCodes.add('OOD_ANOMALY_FLAGGED');
    if (profile.profiler_mode === 'gbdt_lightgbm_v1') reasonCodes.add('PROFILER_GBDT_ML');
    else if (profile.profiler_mode === 'logreg_ml_v1') reasonCodes.add('PROFILER_LOGREG_ML');
    else reasonCodes.add('PROFILER_RULE_ENGINE');

    rationale = `Profile classified as ${profile.stage} via ${profile.model_source} (conf=${profile.confidence.toFixed(2)}); ${winner.name} selected (S=${winner.score.toFixed(3)}: B=${winner.breakdown.B}, C=${winner.breakdown.C}, T=${winner.breakdown.T}, K=${winner.breakdown.K}).`;
    if (rejected.length > 0) {
      rationale += ` Rejected ${rejected.length} candidate(s) via safety/resource gates.`;
    }
  }

  for (const attackType of profile.detected_attack_types ?? []) {
    reasonCodes.add(`ATTACK_${attackType.toUpperCase()}`);
  }

  const orchestrationAction =
    executionMode === 'recommendation_only'
      ? `RECOMMEND_ONLY -> ${selectedDecoy} (egress_deny_default)`
      : `ROUTE_PROXY_LOCAL -> ${selectedDecoy} (egress_block_enforced)`;

  const outcomeMetrics = estimateOutcomeMetrics(
    selectedDecoy,
    profile.stage,
    fallbackUsed,
    options?.eventCount ?? 6,
  );

  return {
    selected_decoy: selectedDecoy,
    fallback_used: fallbackUsed,
    fallback_reason: fallbackReason,
    execution_mode: executionMode,
    orchestration_action: orchestrationAction,
    policy_version: POLICY_VERSION,
    weights,
    behaviour_profile: profile,
    context_version: effectiveContext.context_version,
    context_snapshot: buildContextSummary(effectiveContext),
    missing_context: effectiveContext.missing_context,
    reason_codes: [...reasonCodes],
    candidates_ranked: evaluated,
    rejected_candidates: rejected,
    outcome_metrics: outcomeMetrics,
    rationale,
    decision_latency_ms: latencyMs,
  };
}
