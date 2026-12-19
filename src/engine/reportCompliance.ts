import type { ReportComplianceItem } from '../types/deception.ts';

export const REPORT_COMPLIANCE_MATRIX: ReportComplianceItem[] = [
  {
    section: '§4.1 & §4.2 — Event Collection & Normalization',
    requirement: 'Collect sensor logs, HMAC pseudonymize source IPs, strict UTC validation, quarantine corrupt JSONL.',
    status: 'implemented',
    module: 'src/engine/eventCollector.ts · python_lab/src/event_collector.py',
    note: 'Live workbench normalizes OpenCanary, Cowrie, and Vulnerable Web API JSONL with deduplication and quarantine.',
  },
  {
    section: '§4.3 & §2.3 — Feature Engineering & Transitions',
    requirement: 'Sliding window rates, unique services, auth failure ratio, path diversity, exploit hits, command families, stage transitions, depth, missing-data indicators.',
    status: 'implemented',
    module: 'src/engine/featureExtractor.ts · python_lab/src/feature_extractor.py',
    note: 'All 12 numerical ML features + dominant stage transition pair + explicit missing-data flags computed per session.',
  },
  {
    section: '§4.4 & §3.3 — Real ML Behaviour Profiling & Clustering',
    requirement: 'Compare transparent rule baseline against trained lightweight ML classifier (LightGBM / Logistic Regression) + unsupervised clustering/anomaly flag + unknown abstention.',
    status: 'implemented',
    module: 'src/engine/mlModel.ts · python_lab/src/train_model.py',
    note: 'Fixed prior mismatch (no hardcoded logits). Trains real Newton GBDT ensemble, L2 Multinomial LogReg, and K-Means anomaly detector on grouped train/val/test splits. Python bundle uses genuine LightGBM + scikit-learn.',
  },
  {
    section: '§4.5 & §2.4 — Versioned Context Model',
    requirement: 'Network zone, exposed services, time window, asset criticality, alert severity, CPU/RAM limits, containment policy, versioned audit snapshots, missing-context fallback.',
    status: 'implemented',
    module: 'src/engine/contextRegistry.ts · python_lab/src/context_registry.py',
    note: 'Context auto-increments semantic versions on save, logs full history snapshots, and enforces SAFE_FALLBACK_CONTEXT on faults.',
  },
  {
    section: '§4.6 & §4.7 — Intelligent Weighted Selection S(h|b,c)',
    requirement: 'S(h|b,c) = w1·B(h,b) + w2·C(h,c) + w3·T(h) - w4·K(h) with allowlist, health, CPU/RAM, egress isolation, and Scope Gate 5.6 pre-scoring filters.',
    status: 'implemented',
    module: 'src/engine/selectionPolicy.ts · python_lab/src/selection_policy.py',
    note: 'Outputs ranked scores, rejected candidates, gate types, and explicit note that S is a ranking score, not a probability.',
  },
  {
    section: '§4.9 & §5.3 — Explainability, Reason Codes & Tamper-Evident Audit',
    requirement: 'Decision records include reason codes, context snapshot, candidates, rejection reasons, policy version, outcome metrics, and SHA-256 hash chaining.',
    status: 'implemented',
    module: 'src/engine/auditLogger.ts · python_lab/src/audit_logger.py',
    note: 'Includes live hash-chain verifier and non-destructive tamper-detection self-test.',
  },
  {
    section: '§6.2–§6.6 — Baselines, Ablations, CIs & Leakage Control',
    requirement: 'Compare B1–B4 vs P, report Precision/Recall/F1, Confusion Matrix, engagement, useful events, cost, latency, 95% CIs, and zero split leakage.',
    status: 'implemented',
    module: 'src/engine/evaluator.ts · python_lab/src/evaluate.py',
    note: '12 held-out + 4 validation disjoint scenario families; renders confusion matrix heatmap and 3-way profiler ablation.',
  },
  {
    section: '§4.1.B & §4.2 — Live Docker/KVM Decoys & External Benchmark CSVs',
    requirement: 'Run real Cowrie/OpenCanary/KVM containers with iptables egress blocking and train offline on downloaded CIC-IDS2018 / UNSW-NB15 / CTU-13 CSVs.',
    status: 'partial_offline',
    module: 'python_lab/docker-compose.yml · python_lab/src/train_model.py',
    note: 'Cannot mount nested KVM/Docker or download multi-GB CSVs inside the web sandbox. Complete runnable Docker Compose + LightGBM CSV training scripts are provided in python_lab/.',
  },
];
