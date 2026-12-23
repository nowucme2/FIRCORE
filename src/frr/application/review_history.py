import json
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ValidationError

from frr.core.config import settings
from frr.domain.findings import ReviewResult


@dataclass(frozen=True)
class ReviewHistoryItem:
    id: str
    folder: str
    filename: str
    vendor: str
    finding_count: int
    highest_severity: str
    created_at: str
    confirmed_count: int = 0
    manual_validation_count: int = 0
    informational_count: int = 0
    review_type: str = "scan"
    baseline_review_id: str | None = None
    resolved_count: int = 0
    still_present_count: int = 0
    #: The name the configuration was uploaded under. ``filename`` is the
    #: stored copy, renamed to the review name; reports are named after this.
    source_filename: str = ""


class _StoredReview(BaseModel):
    item: dict
    result: ReviewResult


@dataclass(frozen=True)
class ReviewHistoryRecord:
    item: ReviewHistoryItem
    result: ReviewResult


class ReviewHistoryStore:
    def __init__(self, root: Path | None = None, owner: str | None = None) -> None:
        base = root or Path(settings.storage_root) / "_history"
        if owner and root is None:
            base = base / "_users" / sha256(owner.encode("utf-8")).hexdigest()[:24]
        self.root = base.resolve()
        self.max_items = settings.max_review_history

    def save(
        self,
        folder: str,
        filename: str,
        result: ReviewResult,
        review_type: str = "scan",
        baseline_review_id: str | None = None,
        source_filename: str = "",
    ) -> ReviewHistoryItem:
        self.root.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        item = ReviewHistoryItem(
            id=uuid4().hex,
            folder=folder,
            filename=filename,
            vendor=result.vendor,
            finding_count=len(result.findings),
            confirmed_count=result.finding_status_counts.get("confirmed", 0),
            manual_validation_count=result.finding_status_counts.get("manual_validation", 0),
            informational_count=result.finding_status_counts.get("informational", 0),
            highest_severity=self._highest_severity(result),
            created_at=datetime.now(UTC).isoformat(),
            review_type=review_type,
            baseline_review_id=baseline_review_id,
            resolved_count=sum(item.status == "resolved" for item in result.rescan_verifications),
            still_present_count=sum(item.status == "still_present" for item in result.rescan_verifications),
            source_filename=source_filename,
        )
        payload = {
            "item": item.__dict__,
            "result": result.model_dump(mode="json"),
        }
        target = self.root / f"{item.id}.json"
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        target.chmod(0o600)
        self._write_summary(target, item)
        self.prune()
        return item

    def list_items(self) -> list[ReviewHistoryItem]:
        items = [item for path in self._paths() if (item := self._try_item(path))]
        ordered = sorted(items, key=lambda item: item.created_at, reverse=True)
        return ordered[: self.max_items] if self.max_items else ordered

    def get(self, review_id: str) -> ReviewHistoryRecord:
        path = self._path(review_id)
        if not path.exists():
            raise FileNotFoundError(review_id)
        return self._read(path)

    def update_task(self, review_id: str, task_id: str, status: str, assessor_notes: str = "", evidence_record: str = "") -> ReviewHistoryRecord:
        record = self.get(review_id)
        task = next((item for item in record.result.manual_validation_tasks if item.id == task_id), None)
        if task is None:
            raise KeyError(task_id)
        task.status = status
        task.assessor_notes = assessor_notes
        task.evidence_record = evidence_record
        path = self._path(review_id)
        payload = {"item": record.item.__dict__, "result": record.result.model_dump(mode="json")}
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self._write_summary(path, record.item)
        return ReviewHistoryRecord(item=record.item, result=record.result)

    def delete(self, review_id: str) -> None:
        path = self._path(review_id)
        if not path.exists():
            raise FileNotFoundError(review_id)
        path.unlink()
        self._summary_path(path).unlink(missing_ok=True)

    def clear(self) -> int:
        deleted = 0
        for path in self._paths():
            path.unlink(missing_ok=True)
            self._summary_path(path).unlink(missing_ok=True)
            deleted += 1
        return deleted

    def prune(self) -> int:
        records = sorted(
            (
                (item.created_at, path)
                for path in self._paths()
                if (item := self._try_item(path))
            ),
            key=lambda item: item[0],
            reverse=True,
        )
        if not self.max_items:
            return 0
        deleted = 0
        for _, path in records[self.max_items :]:
            path.unlink(missing_ok=True)
            self._summary_path(path).unlink(missing_ok=True)
            deleted += 1
        return deleted

    def _paths(self) -> list[Path]:
        if not self.root.exists():
            return []
        return [path for path in self.root.glob("*.json") if path.is_file()]

    def _path(self, review_id: str) -> Path:
        safe_id = "".join(char for char in review_id if char.isalnum())
        return self.root / f"{safe_id}.json"

    def _read(self, path: Path) -> ReviewHistoryRecord:
        # Parsed and validated in one pass by pydantic's JSON reader: on a
        # 140 MB stored FTD review 4.0 s against 6.1 s for json.loads followed
        # by model_validate, with an identical result.
        try:
            stored = _StoredReview.model_validate_json(path.read_bytes())
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc
        item = ReviewHistoryItem(**stored.item)
        result = stored.result
        _backfill_risk(result)
        return ReviewHistoryRecord(item=item, result=result)

    # Listing reviews used to open and validate every stored result, hundreds
    # of megabytes for one large FTD, so the history list took 10 seconds and
    # every save paid it again when pruning. Each record now has a small
    # summary beside it (``<id>.item``, not ``*.json``, so ``_paths`` skips
    # it); a record stored before that gets its summary on first listing.
    def _summary_path(self, path: Path) -> Path:
        return path.with_suffix(".item")

    def _write_summary(self, path: Path, item: ReviewHistoryItem) -> None:
        summary = self._summary_path(path)
        summary.write_text(json.dumps(item.__dict__), encoding="utf-8")
        summary.chmod(0o600)

    def _try_item(self, path: Path) -> ReviewHistoryItem | None:
        summary = self._summary_path(path)
        try:
            if summary.stat().st_mtime >= path.stat().st_mtime:
                return ReviewHistoryItem(**json.loads(summary.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError, TypeError):
            pass
        record = self._try_read(path)
        if record is None:
            summary.unlink(missing_ok=True)
            return None
        try:
            self._write_summary(path, record.item)
        except OSError:
            pass
        return record.item

    def _try_read(self, path: Path) -> ReviewHistoryRecord | None:
        try:
            return self._read(path)
        except (FileNotFoundError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            path.unlink(missing_ok=True)
            return None

    def _highest_severity(self, result: ReviewResult) -> str:
        order = ["critical", "high", "medium", "low", "info"]
        for severity in order:
            if any(finding.severity.value == severity for finding in result.findings):
                return severity
        return "none"


def _backfill_risk(result: ReviewResult) -> None:
    """Rate a review that was stored before risk rating existed.

    Reports are rendered from the stored result, so without this a review saved
    before today would say "not rated" forever however many times it was
    regenerated, and the only remedy would be re-uploading the configuration.

    The rating needs no configuration file: it is computed from the findings and
    the parsed contexts the stored result already carries. A review that has no
    findings, or that is already rated, is left alone.
    """
    if result.risk_summary.band_counts or not result.findings:
        return
    if not result.inventory_contexts:
        return
    # Imported here: the history store is loaded by the API layer, and the risk
    # builder pulls in the whole review engine through the rule catalog.
    from frr.application.object_expansion import ObjectExpansionEngine
    from frr.application.risk_assessment import RiskAssessmentBuilder

    try:
        expansion = ObjectExpansionEngine()
        expanded = [expansion.expanded_model(context) for context in result.inventory_contexts]
        result.risk_summary = RiskAssessmentBuilder().assign(
            result.findings, result.inventory_contexts, expanded
        )
    except Exception:  # noqa: BLE001 - a stored review must still open
        # An older result may not carry everything the rating needs. Showing it
        # unrated is correct; failing to open it is not.
        return
