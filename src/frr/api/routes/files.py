from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Response, status

from frr.api.dependencies import require_user
from frr.api.schemas import (
    BulkFileDeleteRequest,
    BulkFileDeleteResponse,
    StorageFolderCreateRequest,
    StorageFolderResponse,
    StoredFileResponse,
)
from frr.application.audit_log import AuditLog
from frr.application.file_storage import ReviewFileStorage, StoredReviewFile

router = APIRouter()


@router.get("", response_model=list[StoredFileResponse])
def list_files(user: dict = Depends(require_user)) -> list[StoredFileResponse]:
    return [_response(file) for file in ReviewFileStorage(owner=user["sub"]).list_files()]


@router.get("/folders", response_model=list[StorageFolderResponse])
def list_folders(user: dict = Depends(require_user)) -> list[StorageFolderResponse]:
    return [StorageFolderResponse(name=name) for name in ReviewFileStorage(owner=user["sub"]).list_folders()]


@router.post("/folders", response_model=StorageFolderResponse, status_code=status.HTTP_201_CREATED)
def create_folder(
    payload: StorageFolderCreateRequest,
    user: dict = Depends(require_user),
) -> StorageFolderResponse:
    try:
        return StorageFolderResponse(name=ReviewFileStorage(owner=user["sub"]).create_folder(payload.name))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/download/{file_id:path}")
def download_file(file_id: str, user: dict = Depends(require_user)) -> Response:
    try:
        file, content = ReviewFileStorage(owner=user["sub"]).read(file_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found") from exc
    return Response(
        content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(file.filename)}"},
    )


@router.get("/content/{file_id:path}")
def file_content(file_id: str, user: dict = Depends(require_user)) -> Response:
    try:
        _, content = ReviewFileStorage(owner=user["sub"]).read(file_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found") from exc
    return Response(content, media_type="text/plain; charset=utf-8")


@router.delete("/{file_id:path}", status_code=status.HTTP_204_NO_CONTENT)
def delete_file(file_id: str, user: dict = Depends(require_user)) -> None:
    try:
        ReviewFileStorage(owner=user["sub"]).delete(file_id)
        AuditLog().record(user["sub"], "file.delete", file_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found") from exc


@router.post("/delete", response_model=BulkFileDeleteResponse)
def delete_files(
    payload: BulkFileDeleteRequest,
    user: dict = Depends(require_user),
) -> BulkFileDeleteResponse:
    deleted: list[str] = []
    missing: list[str] = []
    storage = ReviewFileStorage(owner=user["sub"])
    for file_id in payload.file_ids:
        try:
            storage.delete(file_id)
            deleted.append(file_id)
        except FileNotFoundError:
            missing.append(file_id)
    if deleted:
        AuditLog().record(user["sub"], "file.bulk_delete", ",".join(deleted))
    return BulkFileDeleteResponse(deleted=deleted, missing=missing)


def _response(file: StoredReviewFile) -> StoredFileResponse:
    return StoredFileResponse(
        id=file.id,
        folder=file.folder,
        filename=file.filename,
        path=file.path,
        size=file.size,
        created_at=file.created_at,
    )
