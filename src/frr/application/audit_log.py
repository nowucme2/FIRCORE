import json
import os
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from frr.core.config import settings


class AuditLog:
    """Append-only, owner-scoped audit events for security-sensitive actions."""

    def record(self, actor: str, action: str, object_id: str, outcome: str = "success") -> None:
        root = Path(settings.storage_root) / "_audit"
        root.mkdir(parents=True, exist_ok=True)
        root.chmod(0o700)
        owner_key = sha256(actor.encode("utf-8")).hexdigest()[:24]
        target = root / f"{owner_key}.jsonl"
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "object_id": object_id,
            "outcome": outcome,
        }
        descriptor = os.open(target, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(descriptor, (json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(descriptor)
