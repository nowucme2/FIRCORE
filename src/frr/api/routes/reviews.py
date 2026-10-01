from datetime import UTC
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from frr.api.dependencies import require_user
from frr.api.schemas import (
    ManualValidationUpdateRequest,
    ReviewHistoryItemResponse,
    ReviewHistoryRecordResponse,
    ReviewResponse,
    StoredFileResponse,
)
from frr.application.audit_log import AuditLog
from frr.application.checklist_files import ChecklistFileError, ChecklistFileParser
from frr.application.clients import ClientDirectory
from frr.application.file_storage import FileStorageError, ReviewFileStorage, StoredReviewFile
from frr.application.finding_identity import finding_fingerprint
from frr.application.review_history import ReviewHistoryStore
from frr.application.review_service import ConfigurationParseError, ReviewService
from frr.application.scan_registry import ScanRegistry
from frr.core.config import settings
from frr.domain.findings import RescanVerification

router = APIRouter()


@router.patch("/{review_id}/manual-validation/{task_id}", response_model=ReviewHistoryRecordResponse)
async def update_manual_validation(review_id: str, task_id: str, request: ManualValidationUpdateRequest, user: dict = Depends(require_user)):
    if request.status not in {"open", "pass", "fail", "not_applicable", "unable_to_verify"}:
        raise HTTPException(status_code=400, detail="Invalid manual-validation status")
    try:
        record = ReviewHistoryStore(owner=user["sub"]).update_task(review_id, task_id, request.status, request.assessor_notes, request.evidence_record)
    except (FileNotFoundError, KeyError) as exc:
        raise HTTPException(status_code=404, detail="Review or task not found") from exc
    return ReviewHistoryRecordResponse(item=ReviewHistoryItemResponse(**record.item.__dict__), result=record.result)


@router.post("/upload", response_model=ReviewResponse)
async def review_upload(
    file: UploadFile = File(...),
    custom_checklist: str = Form(""),
    checklist_file: UploadFile | None = File(None),
    storage_folder: str = Form("default"),
    review_name: str = Form(""),
    client: str = Form(""),
    user: dict = Depends(require_user),
) -> ReviewResponse:
    content = await file.read()
    _validate_config_upload(file.filename, content)
    client_name = ClientDirectory().resolve_upload_client(user, client)
    stored_files: list[StoredReviewFile] = []
    warnings: list[str] = []
    storage = ReviewFileStorage(owner=user["sub"])
    timestamp_prefix = storage_timestamp()
    friendly_name = review_name.strip() or None
    try:
        stored_files.append(
            storage.save(
                storage_folder,
                file.filename or "firewall-config.txt",
                content,
                display_name=f"{friendly_name}-config" if friendly_name else None,
                timestamp_prefix=timestamp_prefix,
            )
        )
    except FileStorageError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    checklist_parts = [custom_checklist.strip()]
    if checklist_file is not None and checklist_file.filename:
        checklist_content = await checklist_file.read()
        try:
            checklist_parts.append(
                ChecklistFileParser().parse(checklist_file.filename, checklist_content)
            )
            stored_files.append(
                storage.save(
                    storage_folder,
                    checklist_file.filename,
                    checklist_content,
                    display_name=f"{friendly_name}-checklist" if friendly_name else None,
                    timestamp_prefix=timestamp_prefix,
                )
            )
        except ChecklistFileError as exc:
            warnings.append(f"Custom checklist ignored: {exc}")
        except FileStorageError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    registry = ScanRegistry()
    scan_id = registry.start(user["sub"], user["role"], client_name, stored_files[0].filename)
    try:
        # A scan is CPU work that can run for minutes on a large export; on the
        # event loop it would stall every other request, dashboards included.
        result = await run_in_threadpool(
            ReviewService().review_config,
            content.decode("utf-8", errors="replace"),
            custom_checklist="\n".join(part for part in checklist_parts if part),
        )
    except ConfigurationParseError as exc:
        registry.fail(scan_id, str(exc))
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    except Exception as exc:
        registry.fail(scan_id, f"{type(exc).__name__}: {exc}")
        raise
    history_item = ReviewHistoryStore(owner=user["sub"]).save(
        folder=stored_files[0].folder,
        filename=stored_files[0].filename,
        result=result,
        source_filename=file.filename or "",
    )
    registry.complete(scan_id, history_item.id, result)
    AuditLog().record(user["sub"], "review.scan", history_item.id)
    return ReviewResponse(
        result=result,
        stored_files=[StoredFileResponse(**item.__dict__) for item in stored_files],
        history_item=ReviewHistoryItemResponse(**history_item.__dict__),
        warnings=warnings,
    )


@router.post("/rescan", response_model=ReviewResponse)
async def review_rescan(
    file: UploadFile = File(...),
    baseline_review_id: str = Form(...),
    storage_folder: str = Form("default"),
    review_name: str = Form(""),
    user: dict = Depends(require_user),
) -> ReviewResponse:
    history = ReviewHistoryStore(owner=user["sub"])
    try:
        baseline = history.get(baseline_review_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Baseline scan not found") from exc
    if baseline.item.review_type != "scan":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="A rescan must use an original scan as its baseline")

    content = await file.read()
    _validate_config_upload(file.filename, content)
    storage = ReviewFileStorage(owner=user["sub"])
    timestamp_prefix = storage_timestamp()
    friendly_name = review_name.strip() or f"{baseline.item.filename}-rescan"
    try:
        stored = storage.save(
            storage_folder,
            file.filename or "firewall-config.txt",
            content,
            display_name=f"{friendly_name}-config",
            timestamp_prefix=timestamp_prefix,
        )
    except FileStorageError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # A rescan belongs to the client its baseline was run for.
    baseline_scan = ScanRegistry().find_by_review(baseline_review_id)
    client_name = ClientDirectory().resolve_upload_client(user, baseline_scan.client if baseline_scan else "")
    registry = ScanRegistry()
    scan_id = registry.start(user["sub"], user["role"], client_name, stored.filename, review_type="rescan")
    service = ReviewService()
    try:
        analyzed = await run_in_threadpool(service.review_config, content.decode("utf-8", errors="replace"))
    except ConfigurationParseError as exc:
        registry.fail(scan_id, str(exc))
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    except Exception as exc:
        registry.fail(scan_id, f"{type(exc).__name__}: {exc}")
        raise
    current_by_fingerprint: dict[str, list] = {}
    for finding in analyzed.findings:
        current_by_fingerprint.setdefault(finding_fingerprint(finding), []).append(finding)
    matched_current = {}
    verifications = []
    for finding in baseline.result.findings:
        fingerprint = finding_fingerprint(finding)
        candidates = current_by_fingerprint.get(fingerprint, [])
        current = candidates.pop(0) if candidates else None
        if current is not None:
            matched_current[finding.id] = current
        verifications.append(
            RescanVerification(
                finding_id=finding.id,
                title=finding.title,
                severity=finding.severity,
                status="still_present" if current is not None else "resolved",
                fingerprint=fingerprint,
            )
        )
    still_present = list(matched_current.values())
    # Project the new analysis onto the baseline IDs. Findings discovered only in
    # the new file are intentionally excluded from the rescan record.
    result = analyzed.model_copy(
        update={
            "review_type": "rescan",
            "baseline_review_id": baseline_review_id,
            "rescan_verifications": verifications,
            "findings": still_present,
            "finding_status_counts": service._finding_status_counts(still_present),
            "manual_validation_tasks": [
                task for task in analyzed.manual_validation_tasks if task.finding_id in {item.id for item in still_present}
            ],
            "custom_checks": [],
            "compliance_summary": service.compliance_engine.summarize(still_present),
            "summary": f"Rescan verified {len(verifications)} baseline findings: "
            f"{len(still_present)} still present and {len(verifications) - len(still_present)} resolved.",
        }
    )
    history_item = history.save(
        folder=stored.folder,
        filename=stored.filename,
        result=result,
        review_type="rescan",
        baseline_review_id=baseline_review_id,
        source_filename=file.filename or "",
    )
    registry.complete(scan_id, history_item.id, result)
    AuditLog().record(user["sub"], "review.rescan", history_item.id)
    return ReviewResponse(
        result=result,
        stored_files=[StoredFileResponse(**stored.__dict__)],
        history_item=ReviewHistoryItemResponse(**history_item.__dict__),
    )


def storage_timestamp() -> str:
    from datetime import datetime

    return datetime.now(UTC).strftime("%Y%m%d%H%M%S")


def _validate_config_upload(filename: str | None, content: bytes) -> None:
    allowed = {".txt", ".conf", ".cfg", ".xml", ".json", ".log"}
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Configuration file exceeds the upload limit")
    if Path(filename or "").suffix.lower() not in allowed:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported configuration file type")


class TraceRequest(BaseModel):
    source: str
    destination: str
    protocol: str = "tcp"
    port: int | None = None
    context: str | None = None


@router.post("/{review_id}/trace")
def trace_packet(review_id: str, payload: TraceRequest, user: dict = Depends(require_user)) -> dict:
    """Can this source reach that destination on this port, per the export?

    Loaded with the same check as opening the review: the caller's own review,
    or one run for their company.
    """
    from frr.api.routes.assistant import _cached_review
    from frr.application.packet_tracer import PacketTracer

    if payload.port is not None and not 0 < payload.port <= 65535:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Port must be between 1 and 65535.")
    from frr.application.rule_positions import vendor_scope

    result = _cached_review(user, review_id)
    with vendor_scope(result.vendor):
        return PacketTracer().trace(
            result, payload.source, payload.destination, payload.protocol, payload.port, payload.context
        ).model_dump()


@router.get("/{review_id}/queries")
def list_graph_queries(review_id: str, user: dict = Depends(require_user)) -> dict:
    """The prebuilt questions for this review, each with its answer's size and tone."""
    from frr.api.routes.assistant import _cached_review
    from frr.application.graph_queries import GraphQueryEngine
    from frr.application.rule_positions import vendor_scope

    result = _cached_review(user, review_id)
    with vendor_scope(result.vendor):
        engine = GraphQueryEngine(result)
        return {
            "queries": [item.model_dump() for item in engine.catalog()],
            "objects": engine.objects(),
        }


class GraphQueryRequest(BaseModel):
    parameter: str | None = None


@router.post("/{review_id}/queries/{query_key}")
def run_graph_query(
    review_id: str, query_key: str, payload: GraphQueryRequest, user: dict = Depends(require_user)
) -> dict:
    """One prebuilt question, answered as a path graph plus one row per rule.

    Loaded with the same check as opening the review.
    """
    from frr.api.routes.assistant import _cached_review
    from frr.application.graph_queries import GraphQueryEngine
    from frr.application.rule_positions import vendor_scope

    result = _cached_review(user, review_id)
    with vendor_scope(result.vendor):
        try:
            return GraphQueryEngine(result).run(query_key, payload.parameter).model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such query.") from None
