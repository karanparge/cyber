import type {
  BehaviourProfile,
  ProfilerMode,
  SessionFeatures,
} from '../types/deception.ts';
import {
  computeAnomalyDistance,
  getTrainedModelBundle,
  inferGbdt,
  inferLogReg,
} from './mlModel.ts';

export function profileBehaviourRules(features: SessionFeatures): BehaviourProfile {
  const evidence: string[] = [];
  const bundle = getTrainedModelBundle();
  const anom = computeAnomalyDistance(features, bundle);

  if (features.event_count === 0) {
    return {
      stage: 'unknown',
      confidence: 0.2,
      evidence: ['No events available in session window'],
      primary_service: 'unknown',
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      top_feature_contributions: [],
    };
  }

  if (features.command_family_count >= 2) {
    evidence.push(`Observed ${features.command_family_count} distinct shell command families`);
    return {
      stage: 'post_compromise',
      confidence: features.command_family_count >= 3 ? 0.94 : 0.88,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      top_feature_contributions: [
        { feature: 'command_family_count', value: features.command_family_count, impact: 0.65 },
        { feature: 'session_depth_score', value: features.session_depth_score, impact: 0.28 },
      ],
    };
  }

  const attacks = features.detected_attack_types ?? [];

  if (features.idor_detected) {
    evidence.push(
      `IDOR enumeration detected: ${features.idor_sequence_length ?? 3}+ incrementing IDs on ${features.idor_template || '/:id'}`,
    );
    return {
      stage: 'exploitation',
      confidence: 0.9,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      detected_attack_types: attacks,
      top_feature_contributions: [
        { feature: 'idor_sequence_length', value: features.idor_sequence_length ?? 3, impact: 0.7 },
        { feature: 'request_path_diversity', value: features.request_path_diversity, impact: 0.22 },
      ],
    };
  }

  if (features.exploit_pattern_count >= 1) {
    const typeNote = attacks.length ? ` [${attacks.join(', ')}]` : '';
    evidence.push(`Detected ${features.exploit_pattern_count} exploit-like payload pattern(s)${typeNote}`);
    return {
      stage: 'exploitation',
      confidence: features.exploit_pattern_count >= 2 ? 0.92 : 0.78,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      detected_attack_types: attacks,
      top_feature_contributions: [
        { feature: 'exploit_pattern_count', value: features.exploit_pattern_count, impact: 0.72 },
        { feature: 'request_path_diversity', value: features.request_path_diversity, impact: 0.18 },
      ],
    };
  }

  if (features.dos_flood_detected) {
    evidence.push(
      `DoS / flood detected: ${features.connection_rate_per_min} req/min (peak 60s window ${features.window_events_per_min}) exceeds 100 req/min threshold`,
    );
    return {
      stage: 'exploitation',
      confidence: 0.91,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      detected_attack_types: attacks,
      top_feature_contributions: [
        { feature: 'connection_rate_per_min', value: features.connection_rate_per_min, impact: 0.78 },
        { feature: 'window_events_per_min', value: features.window_events_per_min, impact: 0.62 },
      ],
    };
  }

  const failRatio = features.auth_failure_ratio ?? 0;
  if (features.auth_attempts >= 3 && failRatio >= 0.65) {
    evidence.push(
      `High authentication failure ratio (${Math.round(failRatio * 100)}%) across ${features.auth_attempts} attempts`,
    );
    return {
      stage: 'credential_probing',
      confidence: features.auth_attempts >= 8 ? 0.91 : 0.84,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      top_feature_contributions: [
        { feature: 'auth_attempts', value: features.auth_attempts, impact: 0.48 },
        { feature: 'auth_failure_ratio', value: failRatio, impact: 0.44 },
      ],
    };
  }

  if (
    features.unique_services >= 2 ||
    features.request_path_diversity >= 4 ||
    features.connection_rate_per_min >= 15
  ) {
    evidence.push(
      `Broad probing: ${features.unique_services} service(s), ${features.request_path_diversity} distinct path(s), ${features.connection_rate_per_min} req/min`,
    );
    return {
      stage: 'reconnaissance',
      confidence: features.unique_services >= 2 ? 0.86 : 0.79,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      top_feature_contributions: [
        { feature: 'unique_services', value: features.unique_services, impact: 0.41 },
        { feature: 'request_path_diversity', value: features.request_path_diversity, impact: 0.31 },
      ],
    };
  }

  if (
    features.auth_attempts === 0 &&
    features.exploit_pattern_count === 0 &&
    features.command_family_count === 0 &&
    features.connection_rate_per_min <= 8 &&
    features.request_path_diversity <= 2
  ) {
    evidence.push('Low-rate normal requests with zero authentication failures or exploit patterns');
    return {
      stage: 'benign',
      confidence: 0.82,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
      model_source: 'Transparent Rule Engine v1',
      missing_data_indicators: features.missing_fields,
      anomaly_distance: anom.distance,
      anomaly_flagged: anom.flagged,
      top_feature_contributions: [
        { feature: 'connection_rate_per_min', value: features.connection_rate_per_min, impact: -0.35 },
      ],
    };
  }

  return {
    stage: 'unknown',
    confidence: 0.44,
    evidence: [
      `Ambiguous activity (${features.event_count} events, ${features.auth_attempts} auth, ${features.connection_rate_per_min} req/min) below rule thresholds`,
    ],
    primary_service: features.primary_service,
    profiler_mode: 'rule_engine_v1',
    model_source: 'Transparent Rule Engine v1',
    missing_data_indicators: features.missing_fields,
    anomaly_distance: anom.distance,
    anomaly_flagged: anom.flagged,
    top_feature_contributions: [],
  };
}

export function profileBehaviour(
  features: SessionFeatures,
  mode: ProfilerMode = 'gbdt_lightgbm_v1',
): BehaviourProfile {
  if (mode === 'rule_engine_v1') {
    return profileBehaviourRules(features);
  }

  const bundle = getTrainedModelBundle();

  const detectedAttacks = features.detected_attack_types ?? [];
  const appendAttackEvidence = (evidence: string[]) => {
    if (features.idor_detected) {
      evidence.push(
        `IDOR enumeration detected: ${features.idor_sequence_length ?? 3}+ incrementing IDs on ${features.idor_template || '/:id'}`,
      );
    }
    if (features.dos_flood_detected) {
      evidence.push(
        `DoS / flood detected: ${features.connection_rate_per_min} req/min (peak 60s window ${features.window_events_per_min}) exceeds 100 req/min threshold`,
      );
    }
    const payloadTypes = detectedAttacks.filter((t) => t !== 'idor' && t !== 'dos_flood');
    if (payloadTypes.length > 0) {
      evidence.push(`Matched exploit signature(s): ${payloadTypes.join(', ')}`);
    }
  };

  if (mode === 'logreg_ml_v1') {
    const pred = inferLogReg(features, bundle);
    const evidence = [
      `Trained L2 Multinomial Logistic Regression predicted ${pred.stage} (${(pred.confidence * 100).toFixed(1)}% posterior)`,
    ];
    appendAttackEvidence(evidence);
    if (features.stage_transitions > 0) {
      evidence.push(`Observed ${features.stage_transitions} tactic transition(s): ${features.dominant_transition}`);
    }
    if (pred.anomalyFlagged) {
      evidence.push(`K-Means anomaly flag: distance ${pred.anomalyDistance} > threshold ${bundle.anomaly_detector.distance_threshold_p97}`);
    }
    return {
      stage: pred.stage,
      confidence: pred.confidence,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'logreg_ml_v1',
      model_source: `Trained Multinomial LogReg (${bundle.logreg.model.model_id})`,
      missing_data_indicators: features.missing_fields,
      anomaly_distance: pred.anomalyDistance,
      anomaly_flagged: pred.anomalyFlagged,
      detected_attack_types: detectedAttacks,
      top_feature_contributions: pred.contributions,
      stage_probabilities: pred.probabilities,
    };
  }

  // Default: Real trained LightGBM-style GBDT classifier
  const pred = inferGbdt(features, bundle);
  const evidence = [
    `Trained GBDT (${bundle.gbdt.model.n_estimators} rounds, depth ${bundle.gbdt.model.max_depth}) predicted ${pred.stage} (${(pred.confidence * 100).toFixed(1)}% posterior)`,
  ];
  appendAttackEvidence(evidence);
  if (features.stage_transitions > 0) {
    evidence.push(`Observed ${features.stage_transitions} tactic transition(s): ${features.dominant_transition}`);
  }
  if (pred.anomalyFlagged) {
    evidence.push(`K-Means anomaly flag: distance ${pred.anomalyDistance} > threshold ${bundle.anomaly_detector.distance_threshold_p97}`);
  }

  return {
    stage: pred.stage,
    confidence: pred.confidence,
    evidence,
    primary_service: features.primary_service,
    profiler_mode: 'gbdt_lightgbm_v1',
    model_source: `Trained GBDT LightGBM-style (${bundle.gbdt.model.model_id})`,
    missing_data_indicators: features.missing_fields,
    anomaly_distance: pred.anomalyDistance,
    anomaly_flagged: pred.anomalyFlagged,
    detected_attack_types: detectedAttacks,
    top_feature_contributions: pred.contributions,
    stage_probabilities: pred.probabilities,
  };
}
