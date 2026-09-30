"""Every scan the platform has run, and the state each is in.

Review history keeps the last few results per account and prunes the rest, so
it cannot answer "how many scans has this client had" or "what is running
right now".  The registry keeps one small record per scan for as long as the
platform runs: who started it, for which client, what it found, and whether it
is running, finished or failed.  The result itself stays in review history;
the record points at it by review id.

A scan marked running by an earlier process was cut off when that process
stopped, so it is reported as ``interrupted`` rather than running forever.
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from frr.application.entities import device_kind
from frr.core.config import settings

#: Identifies this process, so a "running" record left by a previous one can
#: be told apart from a scan that is running now.
BOOT_ID = uuid4().hex
#: Records kept; the oldest are dropped past this.
_MAX_RECORDS = 20_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ScanRecord:
    id: str
    owner: str
    owner_role: str
    client: str
    filename: str
    review_type: str
    status: str  # running | completed | failed | interrupted
    started_at: str
    boot_id: str = BOOT_ID
    finished_at: str | None = None
    duration_seconds: float | None = None
    review_id: str | None = None
    vendor: str | None = None
    device_name: str | None = None
    finding_count: int = 0
    highest_severity: str | None = None
    #: Findings by priority band, P1 first, as the review rated them.
    band_counts: dict[str, int] = field(default_factory=dict)
    error: str | None = None
    #: firewall | router | switch, for the tag beside the device name.
    device_kind: str | None = None


class ScanRegistry:
    _lock = threading.Lock()

    def __init__(self, root: Path | None = None) -> None:
        base = root or Path(settings.storage_root)
        self.path = (base / "_scans.json").resolve()

    def _read(self) -> list[ScanRecord]:
        # The first access of any kind imports the reviews already stored, so
        # the counts start from the platform's real history, not from zero.
        if not self.path.exists():
            self._write(self._from_history())
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        records = []
        for entry in raw if isinstance(raw, list) else []:
            try:
                records.append(ScanRecord(**entry))
            except TypeError:
                continue
        return records

    def _write(self, records: list[ScanRecord]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps([asdict(r) for r in records[-_MAX_RECORDS:]], indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def _update(self, scan_id: str, **changes) -> None:
        with self._lock:
            records = self._read()
            for record in records:
                if record.id == scan_id:
                    for key, value in changes.items():
                        setattr(record, key, value)
                    if "finished_at" in changes:
                        started = datetime.fromisoformat(record.started_at)
                        finished = datetime.fromisoformat(changes["finished_at"])
                        record.duration_seconds = round((finished - started).total_seconds(), 1)
                    break
            self._write(records)

    def start(self, owner: str, owner_role: str, client: str, filename: str, review_type: str = "scan") -> str:
        record = ScanRecord(
            id=uuid4().hex,
            owner=owner.strip().lower(),
            owner_role=owner_role,
            client=client.strip(),
            filename=filename,
            review_type=review_type,
            status="running",
            started_at=_now(),
        )
        with self._lock:
            records = self._read()
            records.append(record)
            self._write(records)
        return record.id

    def complete(self, scan_id: str, review_id: str, result) -> None:
        bands: dict[str, int] = {}
        for finding in result.findings:
            if finding.risk and finding.assessment_status != "informational":
                bands[finding.risk.band] = bands.get(finding.risk.band, 0) + 1
        severities = [f.severity.value for f in result.findings]
        order = ["critical", "high", "medium", "low", "info"]
        highest = next((level for level in order if level in severities), None)
        self._update(
            scan_id,
            status="completed",
            finished_at=_now(),
            review_id=review_id,
            vendor=result.vendor,
            device_name=result.inventory.device_name,
            device_kind=device_kind(result.inventory),
            finding_count=len(result.findings),
            highest_severity=highest,
            band_counts=dict(sorted(bands.items())),
        )

    def fail(self, scan_id: str, error: str) -> None:
        self._update(scan_id, status="failed", finished_at=_now(), error=error[:300])

    def list(self) -> list[ScanRecord]:
        """Every record, newest first, with cut-off scans shown as interrupted."""
        with self._lock:
            records = self._read()
        for record in records:
            if record.status == "running" and record.boot_id != BOOT_ID:
                record.status = "interrupted"
        return sorted(records, key=lambda r: r.started_at, reverse=True)

    def _from_history(self) -> list[ScanRecord]:
        """Records for the reviews already stored when the registry first starts.

        Review history is kept per account under a hash of the sign-in address,
        so the owner is recovered by hashing each known account. A folder no
        account hashes to is skipped: a scan nobody can be credited with would
        only be noise on the dashboards. These scans predate client attribution,
        so they carry no client.
        """
        from frr.application.review_history import ReviewHistoryStore
        from frr.application.user_directory import UserDirectory

        records: list[ScanRecord] = []
        for account in UserDirectory(root=self.path.parent).list_users():
            store = ReviewHistoryStore(owner=account.email)
            if not store.root.exists():
                continue
            for path in store._paths():
                stored = store._try_read(path)
                if stored is None:
                    continue
                item, result = stored.item, stored.result
                bands: dict[str, int] = {}
                for finding in result.findings:
                    if finding.risk and finding.assessment_status != "informational":
                        bands[finding.risk.band] = bands.get(finding.risk.band, 0) + 1
                records.append(
                    ScanRecord(
                        id=uuid4().hex,
                        owner=account.email,
                        owner_role=account.role,
                        client="",
                        filename=item.filename,
                        review_type=item.review_type,
                        status="completed",
                        started_at=item.created_at,
                        boot_id="history",
                        finished_at=item.created_at,
                        review_id=item.id,
                        vendor=item.vendor,
                        device_name=result.inventory.device_name,
                        device_kind=device_kind(result.inventory),
                        finding_count=item.finding_count,
                        highest_severity=item.highest_severity,
                        band_counts=dict(sorted(bands.items())),
                    )
                )
        return sorted(records, key=lambda r: r.started_at)

    def find_by_review(self, review_id: str) -> ScanRecord | None:
        return next((record for record in self.list() if record.review_id == review_id), None)
