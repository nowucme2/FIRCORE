"""Who has used the platform, and when.

A signed token says nothing about whether its holder is still there, so
"online now" is read from activity: every authenticated request stamps the
account's last-seen time, and anyone seen within `ONLINE_WINDOW` counts as
online.  Sign-ins are counted separately, because a login is an event an
administrator asks about ("when did this customer last sign in?") while
last-seen moves with every click.

Held in memory and written to one JSON file beside the account directory,
at most every `_FLUSH_SECONDS`, so a busy page does not rewrite the file on
every request and a restart loses at most that window.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from frr.core.config import settings

#: How recently an account must have made a request to count as online.
ONLINE_WINDOW = timedelta(minutes=15)
_FLUSH_SECONDS = 30.0


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ActivityTracker:
    _lock = threading.Lock()
    #: path -> {email: {"last_seen", "last_login", "login_count"}}
    _cache: dict[Path, dict[str, dict]] = {}
    _flushed_at: dict[Path, float] = {}

    def __init__(self, root: Path | None = None) -> None:
        base = root or Path(settings.storage_root)
        self.path = (base / "_activity.json").resolve()

    def _entries(self) -> dict[str, dict]:
        entries = self._cache.get(self.path)
        if entries is None:
            try:
                entries = json.loads(self.path.read_text(encoding="utf-8"))
                if not isinstance(entries, dict):
                    entries = {}
            except (OSError, json.JSONDecodeError):
                entries = {}
            self._cache[self.path] = entries
            self._flushed_at[self.path] = time.monotonic()
        return entries

    def _flush(self, force: bool = False) -> None:
        if not force and time.monotonic() - self._flushed_at.get(self.path, 0.0) < _FLUSH_SECONDS:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._entries(), indent=2), encoding="utf-8")
        tmp.replace(self.path)
        self._flushed_at[self.path] = time.monotonic()

    def touch(self, email: str) -> None:
        key = (email or "").strip().lower()
        if not key:
            return
        with self._lock:
            entry = self._entries().setdefault(key, {})
            entry["last_seen"] = _now().isoformat()
            self._flush()

    def record_login(self, email: str) -> None:
        key = (email or "").strip().lower()
        if not key:
            return
        with self._lock:
            entry = self._entries().setdefault(key, {})
            stamp = _now().isoformat()
            entry["last_login"] = stamp
            entry["last_seen"] = stamp
            entry["login_count"] = int(entry.get("login_count", 0)) + 1
            self._flush(force=True)

    def snapshot(self) -> dict[str, dict]:
        """Every account's activity, with an ``online`` flag worked out now."""
        cutoff = _now() - ONLINE_WINDOW
        with self._lock:
            entries = {email: dict(entry) for email, entry in self._entries().items()}
        for entry in entries.values():
            try:
                seen = datetime.fromisoformat(entry.get("last_seen", ""))
            except ValueError:
                seen = None
            entry["online"] = bool(seen and seen >= cutoff)
        return entries
