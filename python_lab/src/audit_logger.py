import hashlib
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
        handle.write(json.dumps(base) + "\n")
    return base


def read_audit_log(log_path: str = "logs/audit_decisions.jsonl") -> List[Dict]:
    if not os.path.exists(log_path):
        return []
    with open(log_path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
