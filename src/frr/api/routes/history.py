from fastapi import APIRouter, Depends, HTTPException, status

from frr.api.dependencies import require_user
from frr.api.schemas import (
    ClearHistoryResponse,
    ReviewHistoryItemResponse,
    ReviewHistoryRecordResponse,
)
from frr.application.audit_log import AuditLog
from frr.application.entities import context_word, device_kind
from frr.application.remediation import RemediationPlanner
from frr.application.review_history import ReviewHistoryItem, ReviewHistoryStore
from frr.application.rule_positions import apply_positions, vendor_scope
from frr.application.topology import TopologyBuilder

router = APIRouter()


@router.get("", response_model=list[ReviewHistoryItemResponse])
def list_history(user: dict = Depends(require_user)) -> list[ReviewHistoryItemResponse]:
    return [_item_response(item) for item in ReviewHistoryStore(owner=user["sub"]).list_items()]


@router.delete("", response_model=ClearHistoryResponse)
def clear_history(user: dict = Depends(require_user)) -> ClearHistoryResponse:
    deleted = ReviewHistoryStore(owner=user["sub"]).clear()
    AuditLog().record(user["sub"], "history.clear", "all")
    return ClearHistoryResponse(deleted=deleted)


@router.get("/{review_id}", response_model=ReviewHistoryRecordResponse)
def get_history(review_id: str, user: dict = Depends(require_user)) -> ReviewHistoryRecordResponse:
    try:
        record = ReviewHistoryStore(owner=user["sub"]).get(review_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found") from exc
    response = record_response(record)
    from frr.api.routes.assistant import remember_opened_review

    remember_opened_review(user, review_id, record.result)
    return for_browser(response)


def slim_result(result):
    """The result as the browser receives it.

    ``relationship_summary`` holds every rule-to-object link and path the
    relationship engine found: 36 MB on a 16,000-entry FTD, and the web UI
    never reads it (the Relations view asks the trace and query routes, and
    reports read the stored record on the server). Sending it made a large
    review too heavy to open.
    """
    from frr.domain.findings import RelationshipSummary

    if not result.relationship_summary.policies and not result.relationship_summary.topology_paths:
        return result
    return result.model_copy(update={"relationship_summary": RelationshipSummary()})


def for_browser(response: ReviewHistoryRecordResponse) -> ReviewHistoryRecordResponse:
    return response.model_copy(update={"result": slim_result(response.result)})


def record_response(record) -> ReviewHistoryRecordResponse:
    with vendor_scope(record.result.vendor):
        return _record_response(record)


def _record_response(record) -> ReviewHistoryRecordResponse:
    result = record.result
    # The map is drawn only from what the review stores, so it is rebuilt on
    # every read: a stored review gets map fixes (one box per tunnel, say)
    # without a rescan, and one stored before the map existed gets a map.
    contexts = result.inventory_contexts or [result.inventory]
    result = result.model_copy(update={"topology": TopologyBuilder().build(contexts, result.findings)})
    # Rule numbers as places in the list, schedules and rebuilt rule-pair
    # verdicts, for reviews stored before they existed.
    result = apply_positions(result)
    # Likewise remediation plans, for reviews stored before they existed.
    result = RemediationPlanner().attach(result)
    if result.device_kind is None:
        result = result.model_copy(update={
            "device_kind": device_kind(result.inventory),
            "context_word": context_word(result.vendor),
        })
    return ReviewHistoryRecordResponse(item=_item_response(record.item), result=result)


@router.delete("/{review_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_history(review_id: str, user: dict = Depends(require_user)) -> None:
    try:
        ReviewHistoryStore(owner=user["sub"]).delete(review_id)
        AuditLog().record(user["sub"], "history.delete", review_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found") from exc


def _item_response(item: ReviewHistoryItem) -> ReviewHistoryItemResponse:
    return ReviewHistoryItemResponse(
        id=item.id,
        folder=item.folder,
        filename=item.filename,
        vendor=item.vendor,
        finding_count=item.finding_count,
        confirmed_count=item.confirmed_count,
        manual_validation_count=item.manual_validation_count,
        informational_count=item.informational_count,
        highest_severity=item.highest_severity,
        created_at=item.created_at,
        review_type=item.review_type,
        baseline_review_id=item.baseline_review_id,
        resolved_count=item.resolved_count,
        still_present_count=item.still_present_count,
    )
