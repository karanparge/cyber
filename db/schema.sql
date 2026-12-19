-- AegisDecept Lab PostgreSQL Schema
-- Aligned with Stage I Dissertation Report (Section 4.3, 4.5, 5.3) & Website Monitoring

CREATE TABLE IF NOT EXISTS websites (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  environment TEXT NOT NULL DEFAULT 'production_demo',
  status TEXT NOT NULL DEFAULT 'online',
  monitoring_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  health TEXT NOT NULL DEFAULT 'healthy',
  last_event_at TIMESTAMPTZ,
  event_sources JSONB NOT NULL DEFAULT '{"web_middleware":true,"auth_logs":true,"api_gateway":true,"decoy_telemetry":true}'::jsonb,
  assigned_decoys JSONB NOT NULL DEFAULT '["opencanary_low","vuln_web_api","cowrie_ssh"]'::jsonb,
  integration_key TEXT NOT NULL,
  total_events_collected INTEGER NOT NULL DEFAULT 0,
  suspicious_events_collected INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS context_history (
  context_version TEXT PRIMARY KEY,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  note TEXT NOT NULL,
  network_zone TEXT NOT NULL,
  time_window_label TEXT NOT NULL,
  containment_policy TEXT NOT NULL,
  asset_criticality DOUBLE PRECISION NOT NULL,
  current_alert_severity DOUBLE PRECISION NOT NULL,
  host_cpu_utilization DOUBLE PRECISION NOT NULL,
  high_interaction_approved BOOLEAN NOT NULL DEFAULT FALSE,
  missing_context BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS ml_models (
  model_id TEXT PRIMARY KEY,
  algorithm TEXT NOT NULL,
  seed INTEGER NOT NULL,
  trained_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  dataset_profile TEXT NOT NULL,
  test_accuracy_pct DOUBLE PRECISION NOT NULL,
  test_macro_f1_pct DOUBLE PRECISION NOT NULL,
  test_log_loss DOUBLE PRECISION NOT NULL,
  feature_importances JSONB,
  metadata JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY,
  website_id TEXT REFERENCES websites(id) ON DELETE SET NULL,
  website_name TEXT,
  source_label TEXT NOT NULL DEFAULT 'aegis_middleware',
  event_time TIMESTAMPTZ NOT NULL,
  ingestion_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_pseudonym TEXT NOT NULL,
  decoy_id TEXT NOT NULL,
  target_service TEXT NOT NULL,
  event_type TEXT NOT NULL,
  features JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
  id TEXT PRIMARY KEY,
  website_id TEXT NOT NULL,
  website_name TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  stage TEXT NOT NULL,
  source_pseudonym TEXT NOT NULL,
  path TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged')),
  recommended_decoy TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS decoy_interactions (
  id TEXT PRIMARY KEY,
  website_id TEXT NOT NULL,
  website_name TEXT NOT NULL,
  decoy_id TEXT NOT NULL,
  decoy_name TEXT NOT NULL,
  trap_path TEXT NOT NULL,
  action TEXT NOT NULL,
  payload_summary TEXT NOT NULL,
  source_pseudonym TEXT NOT NULL,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS selection_decisions (
  decision_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  logged_at TIMESTAMPTZ NOT NULL,
  selected_decoy TEXT NOT NULL,
  fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
  execution_mode TEXT NOT NULL,
  orchestration_action TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  context_version TEXT NOT NULL,
  context_snapshot JSONB NOT NULL,
  behaviour_profile JSONB NOT NULL,
  reason_codes JSONB NOT NULL,
  candidates_ranked JSONB NOT NULL,
  rejected_candidates JSONB NOT NULL,
  outcome_metrics JSONB NOT NULL,
  rationale TEXT NOT NULL,
  decision_latency_ms DOUBLE PRECISION NOT NULL,
  prev_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS self_audit_runs (
  run_id TEXT PRIMARY KEY,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  overall_status TEXT NOT NULL,
  passed_count INTEGER NOT NULL,
  total_count INTEGER NOT NULL,
  checks JSONB NOT NULL
);
