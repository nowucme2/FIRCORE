import json
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from urllib.request import Request, urlopen

from frr.application.benchmark_catalog import AKIE_BENCHMARK_SOURCE_PATH


DEFAULT_MARKETPLACE_ROOT = Path(__file__).resolve().parents[3] / "knowledge_base" / "benchmark_marketplace"


@dataclass(frozen=True)
class BenchmarkMarketplaceItem:
    id: str
    source_id: str
    name: str
    url: str
    status: str
    checksum: str | None
    downloaded_at: str | None
    raw_path: str | None
    size_bytes: int = 0
    error: str | None = None


@dataclass(frozen=True)
class BenchmarkMarketplaceScanResult:
    scanned_sources: int
    downloaded: int
    failed: int
    pending_review: int
    items: list[BenchmarkMarketplaceItem]


class BenchmarkMarketplaceService:
    def __init__(
        self,
        source_path: Path | None = None,
        marketplace_root: Path | None = None,
    ) -> None:
        self.source_path = source_path or AKIE_BENCHMARK_SOURCE_PATH
        self.marketplace_root = marketplace_root or DEFAULT_MARKETPLACE_ROOT
        self.raw_root = self.marketplace_root / "raw"
        self.manifest_path = self.marketplace_root / "manifest.json"

    def list_items(self) -> list[BenchmarkMarketplaceItem]:
        return [
            self._item_from_dict(item)
            for item in self._read_manifest().get("items", [])
        ]

    def scan(self, source_ids: list[str] | None = None) -> BenchmarkMarketplaceScanResult:
        sources = self._load_sources()
        selected = [
            source
            for source in sources
            if self._is_downloadable(source) and (source_ids is None or source["id"] in source_ids)
        ]
        items = self.list_items()
        by_id = {item.id: item for item in items}
        downloaded = 0
        failed = 0
        changed_items: list[BenchmarkMarketplaceItem] = []
        for source in selected:
            item_id = _safe(source["id"])
            try:
                content = self._download(source["url"])
                checksum = sha256(content).hexdigest()
                raw_path = self._store_raw(source["id"], checksum, content)
                existing = by_id.get(item_id)
                status = (
                    existing.status
                    if existing and existing.checksum == checksum and existing.status in {"approved", "applied"}
                    else "pending_review"
                )
                item = BenchmarkMarketplaceItem(
                    id=item_id,
                    source_id=source["id"],
                    name=source.get("name") or source["id"],
                    url=source["url"],
                    status=status,
                    checksum=checksum,
                    downloaded_at=_now(),
                    raw_path=str(raw_path),
                    size_bytes=len(content),
                )
                downloaded += 1
            except Exception as exc:  # pragma: no cover - exact network errors vary by platform
                item = BenchmarkMarketplaceItem(
                    id=item_id,
                    source_id=source["id"],
                    name=source.get("name") or source["id"],
                    url=source["url"],
                    status="download_failed",
                    checksum=None,
                    downloaded_at=_now(),
                    raw_path=None,
                    error=str(exc),
                )
                failed += 1
            by_id[item.id] = item
            changed_items.append(item)
        self._write_manifest(list(by_id.values()))
        return BenchmarkMarketplaceScanResult(
            scanned_sources=len(selected),
            downloaded=downloaded,
            failed=failed,
            pending_review=len([item for item in self.list_items() if item.status == "pending_review"]),
            items=changed_items,
        )

    def approve(self, item_id: str) -> BenchmarkMarketplaceItem:
        return self._set_status(item_id, "approved")

    def reject(self, item_id: str) -> BenchmarkMarketplaceItem:
        return self._set_status(item_id, "rejected")

    def apply(self, item_id: str) -> BenchmarkMarketplaceItem:
        item = self._find_item(item_id)
        if item.status != "approved":
            raise ValueError("Only approved marketplace items can be applied.")
        sources_payload = json.loads(self.source_path.read_text(encoding="utf-8"))
        applied_at = _now()
        matched = False
        for source in sources_payload.get("sources", []):
            if source.get("id") == item.source_id:
                source["last_marketplace_checksum"] = item.checksum
                source["last_marketplace_snapshot"] = item.raw_path
                source["last_marketplace_reviewed_at"] = applied_at
                source["marketplace_status"] = "applied"
                matched = True
                break
        if not matched:
            raise KeyError(item.source_id)
        self.source_path.write_text(json.dumps(sources_payload, indent=2) + "\n", encoding="utf-8")
        return self._set_status(item_id, "applied")

    def _load_sources(self) -> list[dict[str, str | None]]:
        payload = json.loads(self.source_path.read_text(encoding="utf-8"))
        return payload.get("sources", [])

    def _is_downloadable(self, source: dict[str, str | None]) -> bool:
        url = source.get("url") or ""
        return url.startswith(("http://", "https://", "file://"))

    def _download(self, url: str) -> bytes:
        if url.startswith("file://"):
            return Path(url.removeprefix("file://")).read_bytes()
        request = Request(url, headers={"User-Agent": "FRR-Benchmark-Marketplace/1.0"})
        with urlopen(request, timeout=30) as response:
            return response.read()

    def _store_raw(self, source_id: str, checksum: str, content: bytes) -> Path:
        target_dir = self.raw_root / _safe(source_id)
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / f"{checksum[:16]}.raw"
        target.write_bytes(content)
        return target

    def _read_manifest(self) -> dict[str, list[dict]]:
        if not self.manifest_path.exists():
            return {"items": []}
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def _write_manifest(self, items: list[BenchmarkMarketplaceItem]) -> None:
        self.marketplace_root.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": _now(),
            "items": [item.__dict__ for item in sorted(items, key=lambda value: value.source_id)],
        }
        self.manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def _find_item(self, item_id: str) -> BenchmarkMarketplaceItem:
        for item in self.list_items():
            if item.id == item_id:
                return item
        raise KeyError(item_id)

    def _set_status(self, item_id: str, status: str) -> BenchmarkMarketplaceItem:
        items = self.list_items()
        updated: BenchmarkMarketplaceItem | None = None
        new_items: list[BenchmarkMarketplaceItem] = []
        for item in items:
            if item.id == item_id:
                updated = BenchmarkMarketplaceItem(**{**item.__dict__, "status": status})
                new_items.append(updated)
            else:
                new_items.append(item)
        if updated is None:
            raise KeyError(item_id)
        self._write_manifest(new_items)
        return updated

    def _item_from_dict(self, item: dict) -> BenchmarkMarketplaceItem:
        return BenchmarkMarketplaceItem(
            id=item["id"],
            source_id=item["source_id"],
            name=item["name"],
            url=item["url"],
            status=item["status"],
            checksum=item.get("checksum"),
            downloaded_at=item.get("downloaded_at"),
            raw_path=item.get("raw_path"),
            size_bytes=item.get("size_bytes", 0),
            error=item.get("error"),
        )


def _safe(value: str) -> str:
    return "".join(char if char.isalnum() or char in "._-" else "-" for char in value)[:100]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
