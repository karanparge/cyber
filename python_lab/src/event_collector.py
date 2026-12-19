import hashlib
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
    ("sqli", re.compile(r"(\bunion\s+select\b|\bor\s+'1'='1'|drop\s+table|--\s*$)", re.IGNORECASE)),
    ("nosql_injection", re.compile(r"(\$ne|\$gt|\$where|\$regex)(?=$|[^a-z0-9_])", re.IGNORECASE)),
    ("xxe", re.compile(r"(<!doctype\b|<!entity\b|system\s+[\"']file://)", re.IGNORECASE)),
    ("ssrf", re.compile(r"(\blocalhost\b|\b127\.0\.0\.1\b|\b169\.254\.169\.254\b|file://|gopher://)", re.IGNORECASE)),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.IGNORECASE)),
    ("xss", re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)),
    ("cmd_injection", re.compile(r"(;\s*(cat|id|whoami|wget|curl)\b|\|\s*(sh|bash)\b)", re.IGNORECASE)),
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
