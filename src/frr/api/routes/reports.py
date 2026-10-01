import re
from enum import StrEnum
from pathlib import PurePath
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel

from frr.api.dependencies import require_user
from frr.application.action_tracker import ActionTrackerWorkbook
from frr.application.audit_log import AuditLog
from frr.application.file_storage import ReviewFileStorage
from frr.application.report_generator import ReportGenerator
from frr.application.review_history import ReviewHistoryStore
from frr.application.review_service import ReviewService

router = APIRouter()


class ReportFormat(StrEnum):
    HTML = "html"
    PDF = "pdf"
    DOCX = "docx"
    #: The workbook the engagement is run from: one row per observation, the
    #: affected rule ids in one cell, and a status the client moves along.
    XLSX = "xlsx"


class ReportRequest(BaseModel):
    config_text: str = ""
    review_id: str | None = None
    custom_checklist: str | None = None
    report_name: str | None = None
    report_timestamp: str | None = None


def _baseline_for(result, user: dict):
    """The scan a rescan verifies, where the record still holds it.

    The tracker scores a rescan against its baseline. History is pruned, so a
    baseline can be gone by the time the tracker is asked for -- in which case
    the sheet falls back to the plain form rather than failing.
    """
    if result.review_type != "rescan" or not result.baseline_review_id:
        return None
    try:
        return ReviewHistoryStore(owner=user["sub"]).get(result.baseline_review_id).result
    except (FileNotFoundError, KeyError, ValueError):
        return None


@router.post("/{report_format}")
def generate_report(
    report_format: ReportFormat,
    payload: ReportRequest,
    user: dict = Depends(require_user),
) -> Response:
    if payload.review_id:
        # Read the way the browser reads it: positions, schedules and rule-pair
        # verdicts for reviews stored before they existed.
        from frr.api.routes.history import record_response

        result = record_response(ReviewHistoryStore(owner=user["sub"]).get(payload.review_id)).result
    else:
        # A request carrying neither a review nor a configuration used to fall
        # through to reviewing the empty string, and the checks that fire on
        # the *absence* of a setting all matched: `{}` returned a 141 KB report
        # announcing "17 distinct findings" about a device that does not exist.
        # A report with nothing behind it is worse than no report.
        if not payload.config_text.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide review_id, or the configuration text to report on.",
            )
        result = ReviewService().review_config(payload.config_text, payload.custom_checklist)
    from frr.application.rule_positions import vendor_scope

    with vendor_scope(result.vendor):
        return _render_report(report_format, payload, user, result)


def _render_report(report_format, payload, user, result) -> Response:
    generator = ReportGenerator()
    if report_format == ReportFormat.HTML:
        content = generator.html(result).encode("utf-8")
        stored = ReviewFileStorage(owner=user["sub"]).save_report(
            report_format.value,
            content,
            report_name=_report_base_name(payload, user),
            timestamp_prefix=_safe_timestamp(payload.report_timestamp),
        )
        AuditLog().record(user["sub"], "report.generate.html", stored.id)
        return Response(content, media_type="text/html", headers=_download_headers(stored.id))
    if report_format == ReportFormat.PDF:
        content = generator.pdf(result)
        stored = ReviewFileStorage(owner=user["sub"]).save_report(
            report_format.value,
            content,
            report_name=_report_base_name(payload, user),
            timestamp_prefix=_safe_timestamp(payload.report_timestamp),
        )
        AuditLog().record(user["sub"], "report.generate.pdf", stored.id)
        return Response(
            content,
            media_type="application/pdf",
            headers=_download_headers(stored.id),
        )
    if report_format == ReportFormat.XLSX:
        content = ActionTrackerWorkbook().build(result, baseline=_baseline_for(result, user))
        stored = ReviewFileStorage(owner=user["sub"]).save_report(
            report_format.value,
            content,
            report_name=_report_base_name(payload, user),
            timestamp_prefix=_safe_timestamp(payload.report_timestamp),
        )
        AuditLog().record(user["sub"], "report.generate.xlsx", stored.id)
        return Response(
            content,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers=_download_headers(stored.id),
        )
    content = generator.docx(result)
    stored = ReviewFileStorage(owner=user["sub"]).save_report(
        report_format.value,
        content,
        report_name=_report_base_name(payload, user),
        timestamp_prefix=_safe_timestamp(payload.report_timestamp),
    )
    AuditLog().record(user["sub"], "report.generate.docx", stored.id)
    return Response(
        content,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers=_download_headers(stored.id),
    )


#: The prefix storage puts on a file to keep it unique: `20260930101500-1a2b3c4d-`.
_STORED_PREFIX = re.compile(r"^\d{14}-[0-9a-f]{8}-")


def _report_base_name(payload, user) -> str | None:
    """The uploaded file's name without its extension -- `edge-fw.conf` gives
    `edge-fw`, and the report becomes `edge-fw_report.pdf`.

    A review stored before the upload name was recorded falls back to its
    stored configuration's name, and a report made from pasted text to the
    name the browser supplied.
    """
    if payload.review_id:
        try:
            item = ReviewHistoryStore(owner=user["sub"]).get(payload.review_id).item
        except (FileNotFoundError, KeyError, ValueError):
            item = None
        if item is not None:
            if item.source_filename and item.source_filename != "firewall-config.txt":
                return PurePath(item.source_filename).stem or None
            stored = _STORED_PREFIX.sub("", PurePath(item.filename).name)
            return re.sub(r"-config$", "", PurePath(stored).stem) or None
    return (payload.report_name or "").strip() or None


def _download_headers(stored_file_id: str) -> dict[str, str]:
    # The download is named `<upload>_report.<format>`; the stored copy keeps
    # its timestamp prefix so two reports of one file do not collide.
    filename = _STORED_PREFIX.sub("", PurePath(stored_file_id).name)
    return {
        "X-FRR-Stored-File": stored_file_id,
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}",
    }


def _safe_timestamp(value: str | None) -> str | None:
    if value and value.isdigit() and len(value) == 14:
        return value
    return None
