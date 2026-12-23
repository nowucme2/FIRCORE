"""One dashboard endpoint, three views.

What a person sees is decided here by their role, not by which cards the
browser draws:

- an administrator sees the platform: accounts, who is online, clients,
  consultants, and every scan;
- a consultant sees their own work: scans running and finished, and the
  clients they serve;
- a customer sees their company: the firewalls reviewed for it, what is
  open on each, and scans in progress -- including those a consultant ran.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status

from frr.api.dependencies import require_user
from frr.api.routes.history import for_browser, record_response
from frr.api.schemas import ReviewHistoryRecordResponse
from frr.application.activity import ActivityTracker
from frr.application.audit_log import AuditLog
from frr.application.clients import ClientDirectory
from frr.application.review_history import ReviewHistoryStore
from frr.application.scan_registry import ScanRecord, ScanRegistry
from frr.application.user_directory import UserDirectory

router = APIRouter()

_STORED_NAME = re.compile(r"^\d{14}-[0-9a-f]{8}-(?P<name>.+?)(?:-config)?(?:\.[A-Za-z0-9]{1,5})?$")
#: Scans sent to the browser, newest first. The dashboard searches, filters
#: and pages them itself; beyond this the API is the place to look.
_RECENT_LIMIT = 500
_DAYS = 14


def _display_name(filename: str) -> str:
    match = _STORED_NAME.match(filename or "")
    return match.group("name") if match else filename


def _parse(stamp: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(stamp) if stamp else None
    except ValueError:
        return None


def _row(record: ScanRecord, names: dict[str, str], viewer: dict) -> dict:
    email = (viewer.get("sub") or "").lower()
    started = _parse(record.started_at)
    elapsed = (datetime.now(UTC) - started).total_seconds() if started and record.status == "running" else None
    return {
        "id": record.id,
        "review_id": record.review_id,
        "name": _display_name(record.filename),
        "device_name": record.device_name,
        "device_kind": record.device_kind or _kind_from_vendor(record.vendor),
        "vendor": record.vendor,
        "client": record.client,
        "owner": record.owner,
        "owner_name": names.get(record.owner) or record.owner,
        "owner_role": record.owner_role,
        "review_type": record.review_type,
        "status": record.status,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
        "duration_seconds": record.duration_seconds,
        "elapsed_seconds": round(elapsed, 1) if elapsed is not None else None,
        "finding_count": record.finding_count,
        "highest_severity": record.highest_severity,
        "band_counts": record.band_counts,
        # Where the browser opens the review from: an account's own history,
        # or the dashboard's client-checked route.
        "open_via": "history" if record.owner == email else "dashboard",
        "error": record.error if viewer.get("role") != "customer" else None,
    }


def _kind_from_vendor(vendor: str | None) -> str:
    """Records made before device kinds were kept: firewall platforms are firewalls."""
    if not vendor:
        return "device"
    from frr.application.entities import NETWORK_DEVICE_VENDORS

    return "device" if vendor in NETWORK_DEVICE_VENDORS else "firewall"


def _latest_per_device(records: list[ScanRecord]) -> list[ScanRecord]:
    """The most recent completed scan of each firewall, per client."""
    latest: dict[tuple[str, str], ScanRecord] = {}
    for record in records:  # newest first
        if record.status != "completed":
            continue
        key = (record.client.lower(), (record.device_name or _display_name(record.filename)).lower())
        latest.setdefault(key, record)
    return list(latest.values())


def _daily(records: list[ScanRecord]) -> list[dict]:
    today = datetime.now(UTC).date()
    days = [today - timedelta(days=offset) for offset in range(_DAYS - 1, -1, -1)]
    counts: dict = defaultdict(lambda: {"completed": 0, "failed": 0})
    for record in records:
        started = _parse(record.started_at)
        if started is None:
            continue
        bucket = "failed" if record.status in {"failed", "interrupted"} else "completed"
        counts[started.date()][bucket] += 1
    return [{"date": day.isoformat(), **counts[day]} for day in days]


def _window_counts(records: list[ScanRecord]) -> dict:
    now = datetime.now(UTC)
    started = [(_parse(r.started_at), r) for r in records]
    return {
        "total": len(records),
        "today": sum(1 for at, _ in started if at and at.date() == now.date()),
        "week": sum(1 for at, _ in started if at and at >= now - timedelta(days=7)),
        "running": sum(1 for r in records if r.status == "running"),
        "failed_week": sum(
            1 for at, r in started if at and at >= now - timedelta(days=7) and r.status in {"failed", "interrupted"}
        ),
    }


def _open_bands(records: list[ScanRecord]) -> dict[str, int]:
    """Findings by band across the latest scan of each firewall."""
    totals: Counter = Counter()
    for record in _latest_per_device(records):
        totals.update(record.band_counts)
    return {band: totals.get(band, 0) for band in ("P1", "P2", "P3", "P4")}


def _client_rows(client_names: list[str], records: list[ScanRecord], accounts, names: dict[str, str],
                 include_unassigned: bool = False) -> list[dict]:
    rows = []
    if include_unassigned and any(not r.client for r in records):
        # Scans nobody attributed to a client still count; showing them as a
        # row is how an administrator sees there is tidying to do.
        client_names = [*client_names, ""]
    for client in client_names:
        scans = [r for r in records if (r.client or "").lower() == client.lower()]
        latest = _latest_per_device(scans)
        bands: Counter = Counter()
        for record in latest:
            bands.update(record.band_counts)
        customers = [a for a in accounts if a.role == "customer" and a.client.lower() == client.lower()]
        consultants = sorted({names.get(r.owner) or r.owner for r in scans if r.owner_role == "consultant"})
        rows.append(
            {
                "name": client or "Unassigned",
                "unassigned": not client,
                # A customer account with no company is its own client, named by
                # its address until someone sets the company.
                "no_company": "@" in client,
                "scans": len(scans),
                "devices": len(latest),
                "last_scan": scans[0].started_at if scans else None,
                "running": sum(1 for r in scans if r.status == "running"),
                "open_p1": bands.get("P1", 0),
                "open_p2": bands.get("P2", 0),
                "customer_users": len(customers),
                "consultants": consultants,
            }
        )
    return sorted(rows, key=lambda row: (row["last_scan"] is None, row["last_scan"] or ""), reverse=False)


@router.get("")
def dashboard(user: dict = Depends(require_user)) -> dict:
    role = user.get("role")
    email = (user.get("sub") or "").lower()
    users = UserDirectory()
    accounts = users.list_users()
    names = {a.email: a.name or a.email for a in accounts}
    records = ScanRegistry().list()
    clients = ClientDirectory(users=users)
    base = {"role": role, "generated_at": datetime.now(UTC).isoformat()}

    if role == "admin":
        activity = ActivityTracker().snapshot()
        online = [
            {"email": a.email, "name": a.name or a.email, "role": a.role, "last_seen": activity[a.email].get("last_seen")}
            for a in accounts
            if a.active and activity.get(a.email, {}).get("online")
        ]
        client_names = clients.clients_for(user)
        consultants = []
        for account in accounts:
            if account.role != "consultant":
                continue
            own = [r for r in records if r.owner == account.email]
            entry = activity.get(account.email, {})
            consultants.append(
                {
                    "email": account.email,
                    "name": account.name or account.email,
                    "active": account.active,
                    "online": bool(entry.get("online")),
                    "last_seen": entry.get("last_seen"),
                    "last_login": entry.get("last_login"),
                    "scans": len(own),
                    "scans_week": _window_counts(own)["week"],
                    "running": sum(1 for r in own if r.status == "running"),
                    "clients": len({r.client for r in own if r.client}),
                }
            )
        by_role = Counter(a.role for a in accounts)
        return {
            **base,
            "users": {
                "total": len(accounts),
                "active": sum(1 for a in accounts if a.active),
                "by_role": {r: by_role.get(r, 0) for r in ("admin", "consultant", "customer")},
                "online": len(online),
            },
            "online_users": sorted(online, key=lambda item: item["last_seen"] or "", reverse=True),
            "scans": _window_counts(records),
            "open_bands": _open_bands(records),
            "client_count": len(client_names),
            "clients": _client_rows(client_names, records, accounts, names, include_unassigned=True),
            "consultants": sorted(consultants, key=lambda item: -item["scans"]),
            "running": [_row(r, names, user) for r in records if r.status == "running"],
            "recent": [_row(r, names, user) for r in records[:_RECENT_LIMIT]],
            "recent_total": len(records),
            "daily": _daily(records),
            "client_names": client_names,
        }

    if role == "consultant":
        own = [r for r in records if r.owner == email]
        client_names = clients.clients_for(user)
        return {
            **base,
            "scans": _window_counts(own),
            "open_bands": _open_bands(own),
            "client_count": len(client_names),
            # A consultant's view of a client is their own work for it; other
            # consultants' scans of the same client are not theirs to see.
            "clients": _client_rows(
                client_names, own, [a for a in accounts if a.created_by == email], names, include_unassigned=True
            ),
            "running": [_row(r, names, user) for r in own if r.status == "running"],
            "recent": [_row(r, names, user) for r in own[:_RECENT_LIMIT]],
            "recent_total": len(own),
            "daily": _daily(own),
            "client_names": client_names,
        }

    client = clients.client_of(user)
    mine = [r for r in records if client and r.client.lower() == client.lower()]
    latest = _latest_per_device(mine)
    return {
        **base,
        "client": client,
        "scans": _window_counts(mine),
        "open_bands": _open_bands(mine),
        "devices": [_row(r, names, user) for r in latest],
        "running": [_row(r, names, user) for r in mine if r.status == "running"],
        "recent": [_row(r, names, user) for r in mine[:_RECENT_LIMIT]],
        "recent_total": len(mine),
        "consultants": sorted({names.get(r.owner) or r.owner for r in mine if r.owner_role == "consultant"}),
        "last_review": latest[0].finished_at if latest else None,
    }


@router.get("/reviews/{review_id}", response_model=ReviewHistoryRecordResponse)
def open_review(review_id: str, user: dict = Depends(require_user)) -> ReviewHistoryRecordResponse:
    """A review someone else ran, opened by a person entitled to it.

    Review history is private to the account that ran the scan. A customer is
    entitled to every review run for their company, and an administrator to
    all; anyone else is refused here, whatever the browser asked for.
    """
    stored = load_review(user, review_id)
    AuditLog().record(user["sub"], "review.open", review_id)
    response = record_response(stored)
    from frr.api.routes.assistant import remember_opened_review

    remember_opened_review(user, review_id, stored.result)
    return for_browser(response)


def load_review(user: dict, review_id: str):
    """A stored review this person may see: their own, or one run for their company."""
    try:
        return ReviewHistoryStore(owner=user["sub"]).get(review_id)
    except FileNotFoundError:
        pass
    record = ScanRegistry().find_by_review(review_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found")
    role = user.get("role")
    email = (user.get("sub") or "").lower()
    allowed = role == "admin" or record.owner == email
    if not allowed and role == "customer":
        client = ClientDirectory().client_of(user)
        allowed = bool(client) and record.client.lower() == client.lower()
    if not allowed:
        # Not 403: whether a review exists for another client is not disclosed.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review not found")
    try:
        return ReviewHistoryStore(owner=record.owner).get(review_id)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="This review is no longer stored; ask your consultant for a rescan.",
        ) from exc
