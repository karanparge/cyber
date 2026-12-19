import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple

DOS_FLOOD_RPM_THRESHOLD = 100.0
IDOR_MIN_INCREMENTING_IDS = 3
_NUMERIC_SEGMENT_RE = re.compile(r"/(\d+)(?=/|$)")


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
