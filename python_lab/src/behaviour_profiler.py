import os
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
