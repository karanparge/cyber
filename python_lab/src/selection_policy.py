from typing import Dict, List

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
