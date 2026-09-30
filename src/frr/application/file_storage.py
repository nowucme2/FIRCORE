from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from re import sub
from uuid import uuid4
from hashlib import sha256

from frr.core.config import settings


class FileStorageError(ValueError):
    pass


@dataclass(frozen=True)
class StoredReviewFile:
    id: str
    folder: str
    filename: str
    path: str
    size: int
    created_at: str


class ReviewFileStorage:
    def __init__(self, root: Path | None = None, owner: str | None = None) -> None:
        base = root or Path(settings.storage_root)
        if owner and root is None:
            base = base / "_users" / sha256(owner.encode("utf-8")).hexdigest()[:24]
        self.root = base.resolve()

    def save(
        self,
        folder_name: str,
        original_filename: str,
        content: bytes,
        display_name: str | None = None,
        timestamp_prefix: str | None = None,
    ) -> StoredReviewFile:
        folder = self._safe_name(folder_name or "default")
        filename = self._stored_filename(original_filename or "uploaded-config.txt", display_name)
        if not content:
            raise FileStorageError("Cannot store an empty file.")

        target_dir = (self.root / folder).resolve()
        self._ensure_inside_root(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        target_dir.chmod(0o700)

        timestamp = timestamp_prefix or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        stored_name = f"{timestamp}-{uuid4().hex[:8]}-{filename}"
        target = (target_dir / stored_name).resolve()
        self._ensure_inside_root(target)
        target.write_bytes(content)
        target.chmod(0o600)
        return self._record(target)

    def save_report(
        self,
        report_format: str,
        content: bytes,
        report_name: str | None = None,
        timestamp_prefix: str | None = None,
    ) -> StoredReviewFile:
        # `<uploaded file>_report.<format>`: the report is named after the
        # configuration it was produced from.
        return self.save(
            "_reports",
            f"report.{report_format}",
            content,
            display_name=f"{report_name}_report" if report_name else None,
            timestamp_prefix=timestamp_prefix,
        )

    def create_folder(self, folder_name: str) -> str:
        folder = self._safe_name(folder_name or "default")
        target_dir = (self.root / folder).resolve()
        self._ensure_inside_root(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        return folder

    def list_folders(self) -> list[str]:
        folders = {"default"}
        if self.root.exists():
            for path in self._paths():
                folders.add(str(path.relative_to(self.root).parent).replace("\\", "/"))
            for path in self.root.iterdir():
                if path.is_dir() and path.name != "_history":
                    folders.add(path.name)
        return sorted(folders, key=lambda value: (value.startswith("_"), value.lower()))

    def list_files(self) -> list[StoredReviewFile]:
        if not self.root.exists():
            return []
        files = [self._record(path) for path in self._paths()]
        return sorted(files, key=lambda item: item.created_at, reverse=True)

    def read(self, file_id: str) -> tuple[StoredReviewFile, bytes]:
        for path in self._paths():
            if self._file_id(path) == file_id:
                return self._record(path), path.read_bytes()
        raise FileNotFoundError(file_id)

    def delete(self, file_id: str) -> None:
        for path in self._paths():
            if self._file_id(path) == file_id:
                path.unlink()
                self._remove_empty_parents(path.parent)
                return
        raise FileNotFoundError(file_id)

    def _paths(self) -> list[Path]:
        if not self.root.exists():
            return []
        return [
            path
            for path in self.root.rglob("*")
            if path.is_file() and "_history" not in path.relative_to(self.root).parts
        ]

    def _record(self, path: Path) -> StoredReviewFile:
        stat = path.stat()
        relative = path.relative_to(self.root)
        return StoredReviewFile(
            id=self._file_id(path),
            folder=str(relative.parent).replace("\\", "/"),
            filename=path.name,
            path=str(relative).replace("\\", "/"),
            size=stat.st_size,
            created_at=datetime.fromtimestamp(stat.st_ctime, timezone.utc).isoformat(),
        )

    def _file_id(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def _safe_name(self, value: str) -> str:
        cleaned = sub(r"[^A-Za-z0-9._ -]+", "-", value).strip(" .-_")
        if not cleaned:
            raise FileStorageError("Folder or file name must contain letters or numbers.")
        return cleaned[:120]

    def _stored_filename(self, original_filename: str, display_name: str | None) -> str:
        original = self._safe_name(original_filename)
        if not display_name:
            return original
        stem = self._safe_name(display_name)
        suffix = Path(original).suffix
        if suffix and not stem.lower().endswith(suffix.lower()):
            return f"{stem}{suffix}"
        return stem

    def _ensure_inside_root(self, path: Path) -> None:
        if self.root != path and self.root not in path.parents:
            raise FileStorageError("Storage path is outside the configured storage root.")

    def _remove_empty_parents(self, folder: Path) -> None:
        while folder != self.root and self.root in folder.parents:
            try:
                folder.rmdir()
            except OSError:
                break
            folder = folder.parent
