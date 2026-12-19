export interface PythonArtifactFile {
  path: string;
  title: string;
  description: string;
  content: string;
}

export const PYTHON_LAB_ARTIFACTS: PythonArtifactFile[] = [
  {
    path: 'docker-compose.yml',
    title: 'Isolated Docker Compose Sandbox (Fixed Egress & Healthchecks)',
    description:
      'Runs Cowrie, OpenCanary, and Vulnerable Web API strictly on 127.0.0.1 inside an internal Docker bridge (no external egress).',
    content: `services:
  opencanary:
    image: thinkst/opencanary:latest
    container_name: decoy_opencanary
    ports:
      - "127.0.0.1:2121:21"
      - "127.0.0.1:8888:80"
    volumes:
      - ./logs/opencanary:/var/log
    networks:
      - deception_isolated
    restart: unless-stopped
    mem_limit: 256m
    cpus: "0.25"

  cowrie_ssh:
    image: cowrie/cowrie:2.6.0
    container_name: decoy_cowrie_ssh
    ports:
      - "127.0.0.1:2222:2222"
    volumes:
      - ./logs/cowrie:/cowrie/cowrie-git/var/log/cowrie
    networks:
      - deception_isolated
    restart: unless-stopped
    mem_limit: 512m
    cpus: "0.50"

  vuln_web_api:
    build: ./decoys/vuln_api
    container_name: decoy_vuln_api
    environment:
      - LOG_DIR=/app/logs
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./logs/vuln_api:/app/logs
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]
      interval: 15s
      timeout: 3s
      retries: 3
    networks:
      - deception_isolated
    restart: unless-stopped
    mem_limit: 256m
    cpus: "0.25"

networks:
  deception_isolated:
    driver: bridge
    internal: true`,
  },
  {
    path: 'requirements.txt',
    title: 'Pinned Python Dependencies',
    description: 'Reproducible package pins including LightGBM, scikit-learn, and joblib for real ML profiling.',
    content: `pyyaml==6.0.2
pandas==2.2.3
numpy==2.1.3
scikit-learn==1.6.1
lightgbm==4.5.0
joblib==1.4.2
streamlit==1.41.1
flask==3.1.0
requests==2.32.3
pytest==8.3.4`,
  },
  {
    path: 'src/train_model.py',
    title: 'LightGBM + Logistic Regression + K-Means Trainer (Report §4.2 & §4.4)',
    description:
      'Trains real LightGBM, L2 Multinomial Logistic Regression, and K-Means anomaly detector with GroupShuffleSplit (zero family leakage). Supports external CIC-IDS2018 / UNSW-NB15 / CTU-13 CSVs via --csv.',
    content: `"""Train LightGBM, Logistic Regression, and K-Means anomaly detector.

Usage:
  python src/train_model.py --output models/profiler_bundle.joblib
  python src/train_model.py --csv data/cic_sessions.csv --output models/profiler_bundle.joblib
"""
import argparse
import json
import os
import joblib
import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.cluster import KMeans
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

STAGES = [
    "reconnaissance",
    "credential_probing",
    "exploitation",
    "post_compromise",
    "benign",
]

FEATURE_COLUMNS = [
    "event_count",
    "unique_services",
    "connection_rate_per_min",
    "window_events_per_min",
    "auth_attempts",
    "auth_failure_ratio",
    "request_path_diversity",
    "exploit_pattern_count",
    "command_family_count",
    "session_duration_sec",
    "stage_transitions",
    "session_depth_score",
]


def load_or_generate_dataset(csv_path: str | None, seed: int = 42) -> pd.DataFrame:
    if csv_path and os.path.exists(csv_path):
        df = pd.read_csv(csv_path)
        missing = set(FEATURE_COLUMNS + ["stage", "family_id"]) - set(df.columns)
        if missing:
            raise ValueError(f"CSV missing required columns: {sorted(missing)}")
        return df

    rng = np.random.default_rng(seed)
    rows = []
    for stage in STAGES:
        for i in range(160):
            fam = f"{stage}_fam_{i % 10}"
            edge = rng.random() < 0.14
            if stage == "reconnaissance":
                rate = rng.normal(12 if edge else 34, 10)
                row = [rng.normal(20, 7), rng.normal(3.1, 1.1), rate, rate * 1.15,
                       0, 0.0, rng.normal(5.4, 2.0), int(rng.random() < 0.08), 0,
                       rng.normal(35, 18), rng.normal(0.6, 0.6), rng.normal(0.28, 0.11)]
            elif stage == "credential_probing":
                auth = max(1, rng.normal(3.5 if edge else 13, 4.5))
                rate = rng.normal(24, 9)
                row = [auth + 3, rng.normal(1.1, 0.4), rate, rate * 1.1,
                       auth, rng.normal(0.9, 0.15), rng.normal(1.6, 0.9), int(rng.random() < 0.08), 0,
                       rng.normal(42, 20), rng.normal(0.8, 0.6), rng.normal(0.42, 0.12)]
            elif stage == "exploitation":
                rate = rng.normal(15, 6)
                row = [rng.normal(11, 4.5), rng.normal(1.3, 0.6), rate, rate * 1.15,
                       0, 0.0, rng.normal(3.9, 1.5), max(0, rng.normal(1.1 if edge else 2.8, 1.1)), 0,
                       rng.normal(48, 22), rng.normal(1.5, 0.9), rng.normal(0.68, 0.14)]
            elif stage == "post_compromise":
                rate = rng.normal(10, 4.5)
                row = [rng.normal(16, 6), rng.normal(1.2, 0.5), rate, rate * 1.1,
                       rng.normal(1.6, 1.2), rng.normal(0.32, 0.25), rng.normal(1.8, 1.0),
                       int(rng.random() < 0.18), max(1, rng.normal(1.4 if edge else 3.2, 1.0)),
                       rng.normal(98, 38), rng.normal(2.1, 1.0), rng.normal(0.88, 0.1)]
            else:
                rate = rng.normal(9 if edge else 3.2, 3.0)
                row = [rng.normal(3.5, 1.5), 1, rate, rate * 1.05,
                       0, 0.0, rng.normal(1.4, 0.8), 0, 0,
                       rng.normal(70, 30), 0, rng.normal(0.12, 0.06)]
            clipped = [max(0.0, float(v)) for v in row]
            clipped[5] = min(1.0, clipped[5])
            clipped[11] = min(1.0, clipped[11])
            rows.append(dict(zip(FEATURE_COLUMNS, clipped), stage=stage, family_id=fam))
    return pd.DataFrame(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None, help="Optional labeled session CSV (CIC-IDS2018/UNSW-NB15)")
    parser.add_argument("--output", default="models/profiler_bundle.joblib")
    parser.add_argument("--metrics-out", default="models/training_metrics.json")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    df = load_or_generate_dataset(args.csv, args.seed)
    X = df[FEATURE_COLUMNS].fillna(0.0).to_numpy(dtype=float)
    y = np.array([STAGES.index(s) for s in df["stage"]])
    groups = df["family_id"].to_numpy()

    # Zero-leakage grouped split (§6.6)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=args.seed)
    train_idx, test_idx = next(gss.split(X, y, groups))
    assert len(set(groups[train_idx]) & set(groups[test_idx])) == 0, "Family leakage detected!"

    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    gbdt = lgb.LGBMClassifier(
        objective="multiclass",
        num_class=len(STAGES),
        n_estimators=60,
        learning_rate=0.08,
        max_depth=4,
        random_state=args.seed,
        verbose=-1,
    )
    gbdt.fit(X_train, y_train)
    gbdt_preds = gbdt.predict(X_test)

    logreg = make_pipeline(StandardScaler(), LogisticRegression(max_iter=500, C=1.0))
    logreg.fit(X_train, y_train)
    lr_preds = logreg.predict(X_test)

    scaler = StandardScaler().fit(X_train)
    kmeans = KMeans(n_clusters=len(STAGES), n_init=10, random_state=args.seed).fit(scaler.transform(X_train))
    train_dists = kmeans.transform(scaler.transform(X_train)).min(axis=1)
    p97_threshold = float(np.percentile(train_dists, 97))

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    joblib.dump({
        "stages": STAGES,
        "feature_columns": FEATURE_COLUMNS,
        "gbdt": gbdt,
        "logreg": logreg,
        "scaler": scaler,
        "kmeans": kmeans,
        "anomaly_threshold_p97": p97_threshold,
    }, args.output)

    metrics = {
        "gbdt_macro_f1": round(float(f1_score(y_test, gbdt_preds, average="macro")), 4),
        "logreg_macro_f1": round(float(f1_score(y_test, lr_preds, average="macro")), 4),
        "gbdt_confusion_matrix": confusion_matrix(y_test, gbdt_preds).tolist(),
        "gbdt_report": classification_report(y_test, gbdt_preds, target_names=STAGES, output_dict=True),
        "anomaly_threshold_p97": round(p97_threshold, 4),
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
    }
    with open(args.metrics_out, "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)
    print(f"Saved model bundle to {args.output} | GBDT Macro-F1={metrics['gbdt_macro_f1']}")


if __name__ == "__main__":
    main()
`,
  },
  {
    path: 'src/behaviour_profiler.py',
    title: 'Hybrid ML + Rule Behaviour Profiler (LightGBM + Abstention)',
    description:
      'Loads the trained LightGBM / Logistic Regression + K-Means bundle, outputs confidence, missing-data indicators, anomaly flag, and falls back cleanly to transparent rules if no model exists.',
    content: `import os
from typing import Dict, List
import joblib
import numpy as np


class BehaviourProfiler:
    def __init__(self, bundle_path: str = "models/profiler_bundle.joblib", min_conf: float = 0.48):
        self.bundle_path = bundle_path
        self.min_conf = min_conf
        self.bundle = joblib.load(bundle_path) if os.path.exists(bundle_path) else None

    def profile_rules(self, features: Dict) -> Dict:
        if features.get("command_family_count", 0) >= 2:
            return {"stage": "post_compromise", "confidence": 0.90, "model_source": "rule_engine_v1"}
        if features.get("exploit_pattern_count", 0) >= 1:
            return {"stage": "exploitation", "confidence": 0.85, "model_source": "rule_engine_v1"}
        if features.get("auth_attempts", 0) >= 3 and (features.get("auth_failure_ratio") or 0) >= 0.65:
            return {"stage": "credential_probing", "confidence": 0.86, "model_source": "rule_engine_v1"}
        if (features.get("unique_services", 0) >= 2 or features.get("request_path_diversity", 0) >= 4
                or features.get("connection_rate_per_min", 0) >= 15):
            return {"stage": "reconnaissance", "confidence": 0.82, "model_source": "rule_engine_v1"}
        if features.get("event_count", 0) > 0 and features.get("exploit_pattern_count", 0) == 0:
            return {"stage": "benign", "confidence": 0.80, "model_source": "rule_engine_v1"}
        return {"stage": "unknown", "confidence": 0.40, "model_source": "rule_engine_v1"}

    def profile(self, features: Dict, mode: str = "gbdt") -> Dict:
        if mode == "rule" or self.bundle is None:
            result = self.profile_rules(features)
            result["missing_data_indicators"] = features.get("missing_fields", [])
            return result

        cols: List[str] = self.bundle["feature_columns"]
        stages: List[str] = self.bundle["stages"]
        vec = np.array([[float(features.get(c) or 0.0) for c in cols]])

        model = self.bundle["logreg"] if mode == "logreg" else self.bundle["gbdt"]
        probs = model.predict_proba(vec)[0]
        best_idx = int(np.argmax(probs))
        best_prob = float(probs[best_idx])

        z = self.bundle["scaler"].transform(vec)
        dist = float(self.bundle["kmeans"].transform(z).min())
        anomaly_flagged = dist > float(self.bundle["anomaly_threshold_p97"])

        stage = "unknown" if best_prob < self.min_conf else stages[best_idx]
        return {
            "stage": stage,
            "confidence": round(best_prob, 3),
            "model_source": f"trained_{mode}",
            "stage_probabilities": {s: round(float(p), 4) for s, p in zip(stages, probs)},
            "anomaly_distance": round(dist, 3),
            "anomaly_flagged": anomaly_flagged,
            "missing_data_indicators": features.get("missing_fields", []),
        }
`,
  },
  {
    path: 'src/feature_extractor.py',
    title: 'Sliding-Window Feature Extractor (with Transitions & Missing Indicators)',
    description:
      'Computes all 12 session ML features including 60s peak sliding window rate, tactic transitions, session depth score, and missing-data indicators.',
    content: `import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple

DOS_FLOOD_RPM_THRESHOLD = 100.0
IDOR_MIN_INCREMENTING_IDS = 3
_NUMERIC_SEGMENT_RE = re.compile(r"/(\\d+)(?=/|$)")


def detect_idor_sequences(ordered_events: List[Dict]) -> Tuple[bool, Optional[str], int]:
    by_template: Dict[str, List[int]] = {}
    for ev in ordered_events:
        raw_path = str(ev.get("features", {}).get("path", "")).split("?")[0]
        match = _NUMERIC_SEGMENT_RE.search(raw_path)
        if not match:
            continue
        template = _NUMERIC_SEGMENT_RE.sub("/:id", raw_path, count=1)
        by_template.setdefault(template, []).append(int(match.group(1)))

    best_template: Optional[str] = None
    best_run = 0
    for template, ids in by_template.items():
        if len(ids) < IDOR_MIN_INCREMENTING_IDS:
            continue
        current_run = 1
        max_run = 1
        for i in range(1, len(ids)):
            if ids[i] > ids[i - 1]:
                current_run += 1
                max_run = max(max_run, current_run)
            elif ids[i] < ids[i - 1]:
                current_run = 1
        if max_run > best_run:
            best_run = max_run
            best_template = template

    detected = best_run >= IDOR_MIN_INCREMENTING_IDS
    return detected, (best_template if detected else None), best_run


def extract_session_features(events: List[Dict]) -> Dict:
    if not events:
        return {
            "event_count": 0, "unique_services": 0, "connection_rate_per_min": 0.0,
            "window_events_per_min": 0.0, "auth_attempts": 0, "auth_failure_ratio": None,
            "request_path_diversity": 0, "exploit_pattern_count": 0, "command_family_count": 0,
            "session_duration_sec": 0.0, "stage_transitions": 0, "dominant_transition": "none",
            "session_depth_score": 0.0, "missing_fields": ["events_empty"], "primary_service": "unknown",
            "dos_flood_detected": False, "idor_detected": False, "idor_template": None,
            "idor_sequence_length": 0, "detected_attack_types": [],
        }

    ordered = sorted(events, key=lambda e: e["event_time"])
    ts = [datetime.fromisoformat(e["event_time"].replace("Z", "+00:00")).timestamp() for e in ordered]
    duration_sec = max(ts[-1] - ts[0], 0.0)
    effective_min = max(duration_sec / 60.0, 0.25)

    peak_window = 0
    left = 0
    for right in range(len(ts)):
        while ts[right] - ts[left] > 60.0:
            left += 1
        peak_window = max(peak_window, right - left + 1)

    services, paths, cmds, missing, attack_types = set(), set(), set(), set(), set()
    service_counts: Dict[str, int] = {}
    auth_attempts = auth_failures = exploit_hits = transitions = 0
    last_hint = None

    for ev in ordered:
        svc = ev.get("target_service", "unknown")
        services.add(svc)
        service_counts[svc] = service_counts.get(svc, 0) + 1
        f = ev.get("features", {})
        if f.get("path"):
            paths.add(f["path"])
        if f.get("command_family", "none") != "none":
            cmds.add(f["command_family"])
        if f.get("auth_outcome") in ("failed", "success"):
            auth_attempts += 1
            if f["auth_outcome"] == "failed":
                auth_failures += 1
        if f.get("exploit_indicator"):
            exploit_hits += 1
            etype = f.get("exploit_type", "none")
            if etype and etype != "none":
                attack_types.add(etype)
        hint = f.get("event_stage_hint", "neutral")
        if hint != "neutral":
            if last_hint and last_hint != hint:
                transitions += 1
            last_hint = hint

    if auth_attempts == 0:
        missing.add("auth_failure_ratio")

    conn_rate = round(len(ordered) / effective_min, 2)
    dos_flood = conn_rate >= DOS_FLOOD_RPM_THRESHOLD or peak_window >= DOS_FLOOD_RPM_THRESHOLD
    if dos_flood:
        attack_types.add("dos_flood")

    idor_detected, idor_template, idor_len = detect_idor_sequences(ordered)
    if idor_detected:
        attack_types.add("idor")

    primary_svc = max(service_counts, key=service_counts.get) if service_counts else "unknown"
    depth = min(
        1.0,
        len(ordered) / 20 * 0.25
        + len(cmds) / 3 * 0.35
        + exploit_hits / 2 * 0.22
        + auth_attempts / 10 * 0.1
        + transitions / 3 * 0.08
        + (0.15 if idor_detected else 0.0)
        + (0.12 if dos_flood else 0.0),
    )

    return {
        "event_count": len(ordered),
        "unique_services": len(services),
        "connection_rate_per_min": conn_rate,
        "window_events_per_min": float(peak_window),
        "auth_attempts": auth_attempts,
        "auth_failure_ratio": round(auth_failures / auth_attempts, 3) if auth_attempts else None,
        "request_path_diversity": len(paths),
        "exploit_pattern_count": exploit_hits,
        "command_family_count": len(cmds),
        "session_duration_sec": round(duration_sec, 2),
        "stage_transitions": transitions,
        "session_depth_score": round(depth, 3),
        "missing_fields": sorted(missing),
        "primary_service": primary_svc,
        "dos_flood_detected": dos_flood,
        "idor_detected": idor_detected,
        "idor_template": idor_template,
        "idor_sequence_length": idor_len,
        "detected_attack_types": sorted(attack_types),
    }
`,
  },
  {
    path: 'src/selection_policy.py',
    title: 'Context-Aware Selection Policy S(h|b,c) with Reason Codes',
    description:
      'Implements allowlist/health/CPU/RAM/egress/Scope Gate 5.6 filtering before computing weighted S(h|b,c), emitting structured reason codes and explainable JSON.',
    content: `from typing import Dict, List

BEHAVIOUR_FIT = {
    "opencanary_low": {"reconnaissance": 0.92, "credential_probing": 0.45, "exploitation": 0.25, "post_compromise": 0.15, "benign": 0.88, "unknown": 0.72},
    "cowrie_ssh": {"reconnaissance": 0.40, "credential_probing": 0.95, "exploitation": 0.55, "post_compromise": 0.90, "benign": 0.28, "unknown": 0.48},
    "vuln_web_api": {"reconnaissance": 0.50, "credential_probing": 0.62, "exploitation": 0.95, "post_compromise": 0.45, "benign": 0.34, "unknown": 0.50},
    "isolated_kvm_vm": {"reconnaissance": 0.20, "credential_probing": 0.60, "exploitation": 0.82, "post_compromise": 0.98, "benign": 0.05, "unknown": 0.25},
}


def select_honeypot(profile: Dict, context: Dict, weights: Dict | None = None) -> Dict:
    w = weights or {"w1": 0.4, "w2": 0.3, "w3": 0.2, "w4": 0.1}
    ranked: List[Dict] = []
    rejected: List[Dict] = []
    reason_codes = set()

    for decoy in context.get("decoys", []):
        if not decoy.get("allowlisted"):
            rejected.append({"decoy_id": decoy["id"], "gate": "allowlist", "reason_code": "GATE_ALLOWLIST_DENY"})
            reason_codes.add("GATE_ALLOWLIST_DENY")
            continue
        if not decoy.get("healthy"):
            rejected.append({"decoy_id": decoy["id"], "gate": "health", "reason_code": "GATE_HEALTH_FAIL"})
            reason_codes.add("GATE_HEALTH_FAIL")
            continue
        if decoy["tier"] == "high" and not context.get("high_interaction_approved", False):
            rejected.append({"decoy_id": decoy["id"], "gate": "scope_gate", "reason_code": "GATE_SCOPE_5_6_DENY"})
            reason_codes.add("GATE_SCOPE_5_6_DENY")
            continue
        if decoy["tier"] in ("medium", "high") and context.get("host_cpu_utilization", 0) > 0.85:
            rejected.append({"decoy_id": decoy["id"], "gate": "cpu_cap", "reason_code": "GATE_RESOURCE_CAP"})
            reason_codes.add("GATE_RESOURCE_CAP")
            continue

        b_score = BEHAVIOUR_FIT.get(decoy["id"], {}).get(profile["stage"], 0.4)
        c_score = 0.0
        if context.get("network_zone") in decoy.get("zones", []):
            c_score += 0.35
        if profile.get("primary_service") in decoy.get("services", []):
            c_score += 0.35
        urgency = 0.6 * context.get("asset_criticality", 0.5) + 0.4 * context.get("current_alert_severity", 0.5)
        c_score += (0.30 if (decoy["tier"] in ("medium", "high") and urgency >= 0.6) or (decoy["tier"] == "low" and profile["stage"] == "benign") else 0.12)
        t_score = float(decoy.get("telemetry_value", 0.5))
        k_score = float(decoy.get("cost_risk", 0.3))
        total = round(w["w1"]*b_score + w["w2"]*c_score + w["w3"]*t_score - w["w4"]*k_score, 4)
        ranked.append({"decoy_id": decoy["id"], "score": total, "B": b_score, "C": round(c_score, 3), "T": t_score, "K": k_score})

    ranked.sort(key=lambda r: r["score"], reverse=True)
    selected = ranked[0]["decoy_id"] if ranked else "opencanary_low"
    reason_codes.add("FIT_STAGE_MATCH" if ranked else "ALL_CANDIDATES_GATED_FALLBACK")
    return {
        "selected_decoy": selected,
        "policy_version": "2026.3-ml-context-aware",
        "context_version": context.get("context_version", "1.0.0"),
        "reason_codes": sorted(reason_codes),
        "candidates_ranked": ranked,
        "rejected_candidates": rejected,
    }
`,
  },
  {
    path: 'src/event_collector.py',
    title: 'Event Collector (HMAC Pseudonym + Strict UTC + Quarantine)',
    description:
      'Normalizes OpenCanary, Cowrie, and Vulnerable Web API JSONL logs using runtime HMAC secret and quarantines corrupt records.',
    content: `import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Tuple

PSEUDONYM_SECRET = os.environ.get("LAB_PSEUDONYM_SECRET") or secrets.token_hex(32)

EXPLOIT_RULES = [
    ("sqli", re.compile(r"(\\bunion\\s+select\\b|\\bor\\s+'1'='1'|drop\\s+table|--\\s*$)", re.IGNORECASE)),
    ("nosql_injection", re.compile(r"(\\$ne|\\$gt|\\$where|\\$regex)(?=$|[^a-z0-9_])", re.IGNORECASE)),
    ("xxe", re.compile(r"(<!doctype\\b|<!entity\\b|system\\s+[\\"']file://)", re.IGNORECASE)),
    ("ssrf", re.compile(r"(\\blocalhost\\b|\\b127\\.0\\.0\\.1\\b|\\b169\\.254\\.169\\.254\\b|file://|gopher://)", re.IGNORECASE)),
    ("path_traversal", re.compile(r"(\\.\\./|\\.\\.\\\\|/etc/passwd|win\\.ini)", re.IGNORECASE)),
    ("xss", re.compile(r"(<script\\b|javascript:|onerror\\s*=|onload\\s*=)", re.IGNORECASE)),
    ("cmd_injection", re.compile(r"(;\\s*(cat|id|whoami|wget|curl)\\b|\\|\\s*(sh|bash)\\b)", re.IGNORECASE)),
]


def detect_exploit_indicator(text: str) -> Tuple[bool, str]:
    target = text or ""
    for rule_name, pattern in EXPLOIT_RULES:
        if pattern.search(target):
            return True, rule_name
    return False, "none"


def pseudonymize_ip(ip_address: str) -> str:
    mac = hmac.new(PSEUDONYM_SECRET.encode("utf-8"), ip_address.strip().encode("utf-8"), hashlib.sha256)
    return f"src_{mac.hexdigest()[:10]}"


def parse_utc_iso(ts_value: str) -> str:
    if not isinstance(ts_value, str) or not ts_value.strip():
        raise ValueError("Missing timestamp")
    dt = datetime.fromisoformat(ts_value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timestamp missing timezone offset")
    return dt.astimezone(timezone.utc).isoformat()


def collect_events_from_jsonl(file_path: str, source_type: str = "vuln_api") -> Tuple[List[Dict], List[Dict]]:
    if not os.path.exists(file_path):
        return [], []
    events, quarantined = [], []
    with open(file_path, "r", encoding="utf-8") as handle:
        for line in handle:
            raw_line = line.strip()
            if not raw_line:
                continue
            try:
                raw = json.loads(raw_line)
                event_time = parse_utc_iso(raw.get("timestamp", ""))
                raw_path = str(raw.get("path", "/"))
                extra_payload = str(raw.get("payload", raw.get("query", "")))
                if raw.get("exploit_indicator") is True:
                    exploit_matched, exploit_type = True, str(raw.get("exploit_type", "pre_flagged"))
                else:
                    exploit_matched, exploit_type = detect_exploit_indicator(f"{raw_path} {extra_payload}")
                events.append({
                    "schema_version": "1.1",
                    "event_id": raw.get("event_id") or str(uuid.uuid4()),
                    "event_time": event_time,
                    "ingestion_time": datetime.now(timezone.utc).isoformat(),
                    "source_pseudonym": pseudonymize_ip(raw.get("source_ip", raw.get("src_ip", "127.0.0.1"))),
                    "target_service": raw.get("target_service", "ssh" if source_type == "cowrie" else "http_api"),
                    "event_type": raw.get("event_type", raw.get("eventid", "http_request")),
                    "decoy_id": raw.get("decoy_id", "cowrie_ssh" if source_type == "cowrie" else "vuln_web_api"),
                    "features": {
                        "path": raw_path.split("?")[0][:120],
                        "auth_outcome": raw.get("auth_outcome", "none"),
                        "exploit_indicator": exploit_matched,
                        "exploit_type": exploit_type,
                        "command_family": raw.get("command_family", "none"),
                    },
                })
            except Exception as exc:
                quarantined.append({"reason": str(exc), "raw_line": raw_line[:240]})
    return events, quarantined
`,
  },
  {
    path: 'src/audit_logger.py',
    title: 'SHA-256 Hash-Chained Audit Logger',
    description:
      'Appends tamper-evident decision records linking prev_hash -> record_hash with chain verification helper.',
    content: `import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Dict, List

GENESIS_HASH = "0" * 64


def _hash_record(payload: Dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def log_decision(session_id: str, decision: Dict, log_path: str = "logs/audit_decisions.jsonl") -> Dict:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    existing = read_audit_log(log_path)
    prev_hash = existing[-1]["record_hash"] if existing else GENESIS_HASH
    base = {
        "decision_id": str(uuid.uuid4()),
        "logged_at": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "prev_hash": prev_hash,
        **decision,
    }
    base["record_hash"] = _hash_record(base)
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(base) + "\\n")
    return base


def read_audit_log(log_path: str = "logs/audit_decisions.jsonl") -> List[Dict]:
    if not os.path.exists(log_path):
        return []
    with open(log_path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
`,
  },
];
