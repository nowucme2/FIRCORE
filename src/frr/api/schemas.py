from pydantic import BaseModel, EmailStr

from frr.application.ai_assistance import AiCitation
from frr.application.knowledge_intelligence import (
    ApprovalMode,
    KnowledgeSourceType,
    UpdateStatus,
)
from frr.domain.findings import ReviewResult


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str = "admin"
    name: str = ""


class SessionResponse(BaseModel):
    email: str
    role: str
    name: str = ""


class UserResponse(BaseModel):
    id: str
    email: str
    name: str
    role: str
    active: bool
    created_at: str
    #: Who onboarded this account. Shown so an administrator can see which
    #: consultant a customer belongs to.
    created_by: str = ""
    #: The client company a customer belongs to.
    organisation: str = ""


class UserCreateRequest(BaseModel):
    email: EmailStr
    password: str
    role: str
    name: str = ""
    organisation: str = ""


class ProfileUpdateRequest(BaseModel):
    name: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class UserUpdateRequest(BaseModel):
    name: str | None = None
    role: str | None = None
    active: bool | None = None
    password: str | None = None
    organisation: str | None = None


class StoredFileResponse(BaseModel):
    id: str
    folder: str
    filename: str
    path: str
    size: int
    created_at: str


class StorageFolderCreateRequest(BaseModel):
    name: str


class StorageFolderResponse(BaseModel):
    name: str


class BulkFileDeleteRequest(BaseModel):
    file_ids: list[str]


class BulkFileDeleteResponse(BaseModel):
    deleted: list[str]
    missing: list[str]


class ClearHistoryResponse(BaseModel):
    deleted: int


class ReviewHistoryItemResponse(BaseModel):
    id: str
    folder: str
    filename: str
    vendor: str
    finding_count: int
    confirmed_count: int = 0
    manual_validation_count: int = 0
    informational_count: int = 0
    highest_severity: str
    created_at: str
    review_type: str = "scan"
    baseline_review_id: str | None = None
    resolved_count: int = 0
    still_present_count: int = 0


class ReviewHistoryRecordResponse(BaseModel):
    item: ReviewHistoryItemResponse
    result: ReviewResult


class ReviewResponse(BaseModel):
    result: ReviewResult
    stored_files: list[StoredFileResponse] = []
    history_item: ReviewHistoryItemResponse | None = None
    warnings: list[str] = []
    #: The configuration extracted from an uploaded Word/PDF document, so the
    #: page can show it: evidence line numbers refer to it, not to the document.
    extracted_config: str | None = None


class ManualValidationUpdateRequest(BaseModel):
    status: str
    assessor_notes: str = ""
    evidence_record: str = ""


class AssistantTurn(BaseModel):
    role: str
    content: str


class AssistantRequest(BaseModel):
    #: The review to answer about. ``review_id`` is preferred: the server loads
    #: the stored review (checking the caller may see it) instead of the
    #: browser uploading the whole result with every question.
    result: ReviewResult | None = None
    review_id: str | None = None
    question: str
    #: The finding open in the panel, if any.
    focus_finding_id: str | None = None
    #: Earlier turns of this conversation, oldest first.
    history: list[AssistantTurn] = []
    #: ``facts`` (FRR's answer, immediate), ``ai`` (the model's explanation),
    #: or ``auto`` (model, falling back to the facts).
    mode: str = "auto"


class AssistantResponse(BaseModel):
    answer: str
    source: str = "deterministic-fallback"
    authoritative_result_unchanged: bool = True
    citations: list[AiCitation] = []
    confidence: str = "deterministic"
    model: str | None = None


class KnowledgeSourceResponse(BaseModel):
    id: str
    name: str
    source_type: KnowledgeSourceType
    url: str
    approval_mode: ApprovalMode
    trust_level: str
    enabled: bool
    import_mode: str
    update_status: str
    access_notes: str


class KnowledgeVersionResponse(BaseModel):
    id: str
    source_id: str
    title: str
    version: str
    content_hash: str
    published_at: str
    summary: str
    keywords: list[str]


class KnowledgeUpdateResponse(BaseModel):
    id: str
    source_id: str
    document_title: str
    previous_version: str | None
    new_version: str
    status: UpdateStatus
    discovered_at: str
    change_summary: str
    impact_summary: str
    added_controls: int
    modified_controls: int
    removed_controls: int
    keywords: list[str]


class KnowledgeDashboardResponse(BaseModel):
    sources: list[KnowledgeSourceResponse]
    versions: list[KnowledgeVersionResponse]
    pending_updates: list[KnowledgeUpdateResponse]
    published_updates: list[KnowledgeUpdateResponse]
    engine_summary: str


class KnowledgeScanResponse(BaseModel):
    scanned_sources: int
    updates_detected: int
    auto_published: int
    pending_approval: int
    updates: list[KnowledgeUpdateResponse]


class BenchmarkMarketplaceItemResponse(BaseModel):
    id: str
    source_id: str
    name: str
    url: str
    status: str
    checksum: str | None
    downloaded_at: str | None
    raw_path: str | None
    size_bytes: int
    error: str | None = None


class BenchmarkMarketplaceScanRequest(BaseModel):
    source_ids: list[str] | None = None


class BenchmarkMarketplaceScanResponse(BaseModel):
    scanned_sources: int
    downloaded: int
    failed: int
    pending_review: int
    items: list[BenchmarkMarketplaceItemResponse]


class VulnerabilityMarketplaceItemResponse(BaseModel):
    id: str
    source_id: str
    name: str
    url: str
    status: str
    checksum: str | None
    downloaded_at: str | None
    raw_path: str | None
    size_bytes: int
    record_count: int
    applied_records: int
    error: str | None = None


class VulnerabilityMarketplaceScanRequest(BaseModel):
    source_ids: list[str] | None = None


class VulnerabilityMarketplaceScanResponse(BaseModel):
    scanned_sources: int
    downloaded: int
    failed: int
    pending_review: int
    items: list[VulnerabilityMarketplaceItemResponse]
