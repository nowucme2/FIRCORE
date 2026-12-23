"""Assessors' decisions on configuration the tool did not understand.

A scan lists the statement families no parser read (see
``config_understanding``). An assessor marks each one *not security relevant*
or *needs a check*; the decision is kept per vendor and applies to every later
scan, and the *needs a check* entries form the backlog of statements to teach
the tool next.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from frr.api.dependencies import require_role
from frr.application.audit_log import AuditLog
from frr.application.config_understanding import LearnedVocabulary

router = APIRouter()
_assessor = require_role("admin", "consultant")


class UnderstandingDecisionRequest(BaseModel):
    vendor: str = Field(min_length=1, max_length=64)
    key: str = Field(min_length=1, max_length=400)
    decision: str = Field(pattern="^(not_relevant|needs_check|clear)$")
    note: str = Field(default="", max_length=1000)
    #: An example line, kept with a "needs a check" decision so whoever writes
    #: the check sees what the statement looks like.
    sample: str = Field(default="", max_length=300)


@router.get("/decisions")
def list_decisions(vendor: str = "", user: dict = Depends(_assessor)) -> dict:
    vocabulary = LearnedVocabulary()
    return {"decisions": vocabulary.decisions(vendor) if vendor else vocabulary.all_decisions()}


@router.post("/decisions")
def record_decision(request: UnderstandingDecisionRequest, user: dict = Depends(_assessor)) -> dict:
    try:
        record = LearnedVocabulary().decide(
            request.vendor, request.key, request.decision, request.note, user["sub"], sample=request.sample
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    AuditLog().record(user["sub"], f"understanding.{request.decision}", f"{request.vendor}: {request.key}")
    return {"vendor": request.vendor, "key": request.key, "record": record}


@router.get("/backlog")
def backlog(user: dict = Depends(_assessor)) -> dict:
    """Statements assessors asked the tool to learn, newest first."""
    items = [
        {"vendor": vendor, "key": key, **record}
        for vendor, entries in LearnedVocabulary().all_decisions().items()
        for key, record in entries.items()
        if record.get("decision") == "needs_check"
    ]
    items.sort(key=lambda item: item.get("at", ""), reverse=True)
    return {"items": items}
