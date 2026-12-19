export type BehaviourStage =
  | 'reconnaissance'
  | 'credential_probing'
  | 'exploitation'
  | 'post_compromise'
  | 'benign'
  | 'unknown';

export type ActiveStage = Exclude<BehaviourStage, 'unknown'>;

export type ProfilerMode = 'rule_engine_v1' | 'logreg_ml_v1' | 'gbdt_lightgbm_v1';

export type SessionizationMode = 'inactivity_timeout' | 'fixed_bucket';

export type NetworkZone = 'dmz' | 'internal' | 'research_lab';

export type DecoyTier = 'low' | 'medium' | 'high';

export type ExecutionMode = 'recommendation_only' | 'active_orchestration';

export type TimeWindowLabel = 'business_hours' | 'off_hours' | 'maintenance';

export type ContainmentPolicy =
  | 'strict_egress_deny'
  | 'standard_isolated'
  | 'research_sandbox';

export interface EventFeatures {
  path: string;
  path_category: string;
  auth_outcome: 'none' | 'failed' | 'success';
  exploit_indicator: boolean;
  exploit_type: string;
  command_family: string;
  event_stage_hint?: ActiveStage | 'neutral';
}

export interface NormalizedEvent {
  schema_version: string;
  event_id: string;
  event_time: string;
  ingestion_time: string;
  source_pseudonym: string;
  decoy_id: string;
  target_service: string;
  event_type: string;
  session_id?: string;
  website_id?: string;
  website_name?: string;
  source_label?: 'aegis_middleware' | 'decoy_trap' | 'synthetic_probe' | 'jsonl_import';
  features: EventFeatures;
}

export interface QuarantinedRecord {
  id: string;
  quarantined_at: string;
  source_format: string;
  reason: string;
  raw_line: string;
}

export interface SessionFeatures {
  event_count: number;
  unique_services: number;
  connection_rate_per_min: number;
  window_events_per_min: number;
  auth_attempts: number;
  auth_failure_ratio: number | null;
  request_path_diversity: number;
  exploit_pattern_count: number;
  command_family_count: number;
  session_duration_sec: number;
  stage_transitions: number;
  dominant_transition: string;
  session_depth_score: number;
  missing_field_count: number;
  missing_fields: string[];
  primary_service: string;
  dos_flood_detected?: boolean;
  idor_detected?: boolean;
  idor_template?: string | null;
  idor_sequence_length?: number;
  detected_attack_types?: string[];
}

export interface SessionRecord {
  session_id: string;
  source_pseudonym: string;
  first_seen: string;
  last_seen: string;
  event_count: number;
  sessionization_mode: SessionizationMode;
  features: SessionFeatures;
  events: NormalizedEvent[];
}

export interface DecoyDefinition {
  id: string;
  name: string;
  tier: DecoyTier;
  services: string[];
  zones: NetworkZone[];
  allowlisted: boolean;
  healthy: boolean;
  telemetry_value: number;
  cost_risk: number;
  last_health_check: string;
  port_binding: string;
  egress_isolated: boolean;
  rollback_snapshot_ready: boolean;
}

export interface ContextSnapshot {
  context_version: string;
  updated_at: string;
  updated_note?: string;
  missing_context: boolean;
  missing_reason?: string;
  network_zone: NetworkZone;
  exposed_services: string[];
  time_window_label: TimeWindowLabel;
  containment_policy: ContainmentPolicy;
  asset_criticality: number;
  current_alert_severity: number;
  host_cpu_utilization: number;
  host_memory_utilization: number;
  high_interaction_approved: boolean;
  min_confidence_threshold: number;
  decoys: DecoyDefinition[];
}

export interface ContextHistoryEntry {
  context_version: string;
  updated_at: string;
  note: string;
  network_zone: NetworkZone;
  asset_criticality: number;
  current_alert_severity: number;
  host_cpu_utilization: number;
  high_interaction_approved: boolean;
  missing_context: boolean;
  containment_policy: ContainmentPolicy;
  time_window_label: TimeWindowLabel;
}

export interface FeatureContribution {
  feature: string;
  value: number;
  impact: number;
}

export interface BehaviourProfile {
  stage: BehaviourStage;
  confidence: number;
  evidence: string[];
  primary_service: string;
  profiler_mode: ProfilerMode;
  model_source: string;
  missing_data_indicators: string[];
  anomaly_distance: number;
  anomaly_flagged: boolean;
  detected_attack_types?: string[];
  top_feature_contributions: FeatureContribution[];
  stage_probabilities?: Record<BehaviourStage, number>;
}

export interface SelectionWeights {
  w1: number;
  w2: number;
  w3: number;
  w4: number;
}

export interface ScoreBreakdown {
  B: number;
  C: number;
  T: number;
  K: number;
}

export interface CandidateEvaluation {
  decoy_id: string;
  name: string;
  tier: DecoyTier;
  score: number;
  breakdown: ScoreBreakdown;
}

export interface RejectedCandidate {
  decoy_id: string;
  name: string;
  reason: string;
  gate: 'allowlist' | 'health' | 'scope_gate' | 'cpu_cap' | 'egress_policy' | 'zone_policy';
  reason_code: string;
}

export interface ContextSnapshotSummary {
  context_version: string;
  network_zone: NetworkZone;
  time_window_label: TimeWindowLabel;
  containment_policy: ContainmentPolicy;
  asset_criticality: number;
  current_alert_severity: number;
  host_cpu_utilization: number;
  host_memory_utilization: number;
  high_interaction_approved: boolean;
  missing_context: boolean;
}

export interface OutcomeMetrics {
  estimated_engagement_sec: number;
  useful_events_collected: number;
  telemetry_yield_score: number;
  containment_status: 'isolated_ok' | 'degraded_fallback';
}

export interface SelectionDecision {
  selected_decoy: string;
  fallback_used: boolean;
  fallback_reason?: string;
  execution_mode: ExecutionMode;
  orchestration_action: string;
  policy_version: string;
  weights: SelectionWeights;
  behaviour_profile: BehaviourProfile;
  context_version: string;
  context_snapshot: ContextSnapshotSummary;
  missing_context: boolean;
  reason_codes: string[];
  candidates_ranked: CandidateEvaluation[];
  rejected_candidates: RejectedCandidate[];
  outcome_metrics: OutcomeMetrics;
  rationale: string;
  decision_latency_ms: number;
}

export interface DecisionRecord extends SelectionDecision {
  decision_id: string;
  logged_at: string;
  session_id: string;
  prev_hash: string;
  record_hash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  total_records: number;
  broken_at_index: number | null;
  broken_decision_id: string | null;
  checked_at: string;
}

export interface PolicyConfig {
  weights: SelectionWeights;
  normalize_weights: boolean;
  execution_mode: ExecutionMode;
  profiler_mode: ProfilerMode;
  sessionization_mode: SessionizationMode;
  inactivity_timeout_minutes: number;
}

// --- ML Model Types ---

export interface FeatureStats {
  name: string;
  mean: number;
  std: number;
}

export interface RegressionTreeNode {
  leaf: boolean;
  value?: number;
  featureIndex?: number;
  threshold?: number;
  left?: RegressionTreeNode;
  right?: RegressionTreeNode;
}

export interface TrainedLogRegModel {
  model_id: string;
  algorithm: 'Multinomial Logistic Regression (L2-Regularized)';
  feature_names: string[];
  class_names: ActiveStage[];
  scaler: FeatureStats[];
  weights: number[][]; // [numClasses][numFeatures]
  biases: number[]; // [numClasses]
  loss_history: Array<{ epoch: number; train_loss: number; val_loss: number }>;
  hyperparams: { learning_rate: number; epochs: number; l2_lambda: number };
}

export interface TrainedGbdtModel {
  model_id: string;
  algorithm: 'Gradient Boosted Decision Trees (LightGBM-style Softmax)';
  feature_names: string[];
  class_names: ActiveStage[];
  init_scores: number[];
  trees: RegressionTreeNode[][]; // [round][classIndex]
  learning_rate: number;
  n_estimators: number;
  max_depth: number;
  loss_history: Array<{ round: number; train_loss: number; val_loss: number }>;
  feature_importances: Array<{ feature: string; importance: number; split_count: number }>;
}

export interface KMeansAnomalyDetector {
  algorithm: 'K-Means Centroid Distance Anomaly Detector';
  k: number;
  centroids: number[][]; // standardized feature space
  distance_threshold_p97: number;
  per_stage_means: Record<ActiveStage, number>;
}

export interface PerClassMetrics {
  stage: BehaviourStage;
  support: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface ModelEvalMetrics {
  accuracy_pct: number;
  macro_f1_pct: number;
  weighted_f1_pct: number;
  log_loss: number;
  support: number;
  per_class: PerClassMetrics[];
  confusion_matrix: {
    labels: ActiveStage[];
    matrix: number[][];
  };
}

export interface DatasetSplitSummary {
  dataset_profile: string;
  sources: Array<{ name: string; count: number; description: string }>;
  total_samples: number;
  train_count: number;
  val_count: number;
  test_count: number;
  grouped_by_family: boolean;
  family_overlap_count: number;
  feature_names: string[];
}

export interface MLTrainingBundle {
  trained_at: string;
  seed: number;
  dataset_summary: DatasetSplitSummary;
  logreg: {
    model: TrainedLogRegModel;
    train_metrics: ModelEvalMetrics;
    val_metrics: ModelEvalMetrics;
    test_metrics: ModelEvalMetrics;
  };
  gbdt: {
    model: TrainedGbdtModel;
    train_metrics: ModelEvalMetrics;
    val_metrics: ModelEvalMetrics;
    test_metrics: ModelEvalMetrics;
  };
  anomaly_detector: KMeansAnomalyDetector;
  rule_baseline_test_metrics: ModelEvalMetrics;
  abstention_threshold: number;
}

export interface MLStatusSummary {
  trained_at: string;
  seed: number;
  dataset_summary: DatasetSplitSummary;
  abstention_threshold: number;
  logreg_summary: {
    algorithm: string;
    hyperparams: TrainedLogRegModel['hyperparams'];
    loss_history: TrainedLogRegModel['loss_history'];
    train_metrics: ModelEvalMetrics;
    val_metrics: ModelEvalMetrics;
    test_metrics: ModelEvalMetrics;
  };
  gbdt_summary: {
    algorithm: string;
    n_estimators: number;
    learning_rate: number;
    max_depth: number;
    loss_history: TrainedGbdtModel['loss_history'];
    feature_importances: TrainedGbdtModel['feature_importances'];
    train_metrics: ModelEvalMetrics;
    val_metrics: ModelEvalMetrics;
    test_metrics: ModelEvalMetrics;
  };
  anomaly_detector: KMeansAnomalyDetector;
  rule_baseline_test_metrics: ModelEvalMetrics;
}

// --- Evaluation Types ---

export interface EvaluationScenario {
  id: string;
  name: string;
  split: 'validation' | 'held_out';
  family_id: string;
  source_benchmark: 'CIC-IDS2018' | 'UNSW-NB15' | 'HoneyNet/CTU-13' | 'Controlled Testbed';
  expected_stage: BehaviourStage;
  expected_decoy: string;
  features: SessionFeatures;
  context_override: Partial<
    Pick<
      ContextSnapshot,
      | 'network_zone'
      | 'asset_criticality'
      | 'current_alert_severity'
      | 'host_cpu_utilization'
      | 'host_memory_utilization'
      | 'high_interaction_approved'
      | 'missing_context'
      | 'time_window_label'
      | 'containment_policy'
    >
  > & {
    unhealthy_decoys?: string[];
  };
  rubric_note: string;
}

export interface PolicyEvaluationSummary {
  policy: string;
  label: string;
  correct_count: number;
  total_count: number;
  selection_accuracy_pct: number;
  ci_95_low_pct: number;
  ci_95_high_pct: number;
  macro_f1_pct: number | null;
  false_positive_rate_pct: number | null;
  false_selection_rate_pct: number;
  avg_engagement_sec: number;
  avg_useful_events: number;
  avg_resource_cost: number;
  median_latency_ms: number;
  p95_latency_ms: number;
  containment_violations: number;
  fallback_rate_pct: number;
}

export interface ScenarioPredictionRow {
  scenario_id: string;
  scenario_name: string;
  source_benchmark: string;
  expected_stage: BehaviourStage;
  predicted_stage: BehaviourStage;
  confidence: number;
  expected_decoy: string;
  predictions: Record<string, string>;
}

export interface ProfilerAblationRow {
  profiler_mode: ProfilerMode;
  label: string;
  stage_accuracy_pct: number;
  macro_f1_pct: number;
  proposed_selection_acc_pct: number;
  false_selection_rate_pct: number;
  avg_confidence_pct: number;
}

export interface EvaluationReport {
  generated_at: string;
  split: 'held_out' | 'all';
  profiler_mode: ProfilerMode;
  weights: SelectionWeights;
  trials_per_scenario: number;
  leakage_check: {
    grouped_by_family: boolean;
    overlap_count: number;
    validation_families: number;
    held_out_families: number;
  };
  summaries: PolicyEvaluationSummary[];
  profiler_ablation: ProfilerAblationRow[];
  per_class_metrics: PerClassMetrics[];
  confusion_matrix: {
    labels: BehaviourStage[];
    matrix: number[][];
  };
  scenario_rows: ScenarioPredictionRow[];
}

export interface ReportComplianceItem {
  section: string;
  requirement: string;
  status: 'implemented' | 'partial_offline';
  module: string;
  note: string;
}

export interface LabStateSummary {
  total_events: number;
  suspicious_events: number;
  risk_score: number;
  threat_level: 'Low' | 'Moderate' | 'High' | 'Critical';
  honeypot_interactions_count: number;
  total_sessions: number;
  total_decisions: number;
  quarantined_count: number;
  duplicate_count: number;
  avg_latency_ms: number;
  missing_context_fallbacks: number;
  containment_violations: number;
  active_profiler_mode: ProfilerMode;
  ml_gbdt_test_f1_pct: number;
  ml_logreg_test_f1_pct: number;
  chain_verification: AuditChainVerification;
}

// --- Monitored Websites, Alerts & Self-Audit Types ---

export interface MonitoredWebsite {
  id: string;
  name: string;
  domain: string;
  environment: 'production_demo' | 'staging' | 'lab';
  status: 'online' | 'offline';
  monitoring_enabled: boolean;
  health: 'healthy' | 'warning' | 'degraded';
  last_event_at: string | null;
  event_sources: {
    web_middleware: boolean;
    auth_logs: boolean;
    api_gateway: boolean;
    decoy_telemetry: boolean;
  };
  assigned_decoys: string[];
  integration_key: string;
  total_events_collected: number;
  suspicious_events_collected: number;
  created_at: string;
}

export interface SecurityAlert {
  id: string;
  website_id: string;
  website_name: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  stage: BehaviourStage;
  source_pseudonym: string;
  path: string;
  created_at: string;
  status: 'open' | 'acknowledged';
  recommended_decoy: string;
}

export interface DecoyInteraction {
  id: string;
  website_id: string;
  website_name: string;
  decoy_id: string;
  decoy_name: string;
  trap_path: string;
  action: string;
  payload_summary: string;
  source_pseudonym: string;
  timestamp: string;
}

export interface SelfAuditCheck {
  id: string;
  name: string;
  category: 'decoy_health' | 'config_consistency' | 'event_delivery' | 'detection_accuracy' | 'ml_integrity';
  status: 'pass' | 'fail' | 'warning';
  detail: string;
  checked_at: string;
}

export interface SelfAuditReport {
  run_id: string;
  checked_at: string;
  overall_status: 'pass' | 'attention_required';
  passed_count: number;
  total_count: number;
  checks: SelfAuditCheck[];
}

export interface TrafficTimelinePoint {
  label: string;
  normal: number;
  suspicious: number;
}
