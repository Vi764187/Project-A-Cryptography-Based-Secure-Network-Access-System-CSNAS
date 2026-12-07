"""
Structured Security Audit Logger (A-FR-06, A-FR-07, A-SR-10).
Records timestamped security decisions without logging sensitive plaintext payloads or keys.
"""
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List


class AuditLogger:
    def __init__(self, log_path: str):
        self.log_path = log_path
        parent = os.path.dirname(log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def log_event(
        self,
        event_type: str,
        actor: str,
        resource: str,
        decision: str,
        reason: str,
        metadata: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "actor": actor,
            "resource": resource,
            "decision": decision,
            "reason": reason,
            "metadata": metadata or {},
        }
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry

    def read_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        return [json.loads(line) for line in lines[-limit:]]
