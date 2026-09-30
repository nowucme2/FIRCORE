from fastapi import APIRouter, Depends, HTTPException, status

from frr.api.dependencies import require_role, require_user
from frr.api.schemas import (
    BenchmarkMarketplaceItemResponse,
    BenchmarkMarketplaceScanRequest,
    BenchmarkMarketplaceScanResponse,
    KnowledgeDashboardResponse,
    KnowledgeScanResponse,
    KnowledgeSourceResponse,
    KnowledgeUpdateResponse,
    KnowledgeVersionResponse,
    VulnerabilityMarketplaceItemResponse,
    VulnerabilityMarketplaceScanRequest,
    VulnerabilityMarketplaceScanResponse,
)
from frr.application.benchmark_marketplace import (
    BenchmarkMarketplaceItem,
    BenchmarkMarketplaceScanResult,
    BenchmarkMarketplaceService,
)
from frr.application.knowledge_intelligence import (
    KnowledgeDashboard,
    KnowledgeRunResult,
    KnowledgeUpdate,
    KnowledgeVersion,
    TrustedKnowledgeSource,
    knowledge_intelligence_service,
)
from frr.application.vulnerability_marketplace import (
    VulnerabilityMarketplaceItem,
    VulnerabilityMarketplaceScanResult,
    VulnerabilityMarketplaceService,
)

router = APIRouter(dependencies=[Depends(require_role("admin"))])
benchmark_marketplace_service = BenchmarkMarketplaceService()
vulnerability_marketplace_service = VulnerabilityMarketplaceService()


@router.get("", response_model=KnowledgeDashboardResponse)
def dashboard(_: dict = Depends(require_user)) -> KnowledgeDashboardResponse:
    return _dashboard_response(knowledge_intelligence_service.dashboard())


@router.post("/scan", response_model=KnowledgeScanResponse)
def scan(_: dict = Depends(require_user)) -> KnowledgeScanResponse:
    return _scan_response(knowledge_intelligence_service.scan())


@router.post("/updates/{update_id}/approve", response_model=KnowledgeUpdateResponse)
def approve(update_id: str, _: dict = Depends(require_user)) -> KnowledgeUpdateResponse:
    try:
        return _update_response(knowledge_intelligence_service.approve(update_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/updates/{update_id}/reject", response_model=KnowledgeUpdateResponse)
def reject(update_id: str, _: dict = Depends(require_user)) -> KnowledgeUpdateResponse:
    try:
        return _update_response(knowledge_intelligence_service.reject(update_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/benchmark-marketplace", response_model=list[BenchmarkMarketplaceItemResponse])
def benchmark_marketplace(_: dict = Depends(require_user)) -> list[BenchmarkMarketplaceItemResponse]:
    return [_marketplace_item_response(item) for item in benchmark_marketplace_service.list_items()]


@router.post("/benchmark-marketplace/scan", response_model=BenchmarkMarketplaceScanResponse)
def scan_benchmark_marketplace(
    payload: BenchmarkMarketplaceScanRequest | None = None,
    _: dict = Depends(require_user),
) -> BenchmarkMarketplaceScanResponse:
    result = benchmark_marketplace_service.scan(payload.source_ids if payload else None)
    return _marketplace_scan_response(result)


@router.post("/benchmark-marketplace/items/{item_id}/approve", response_model=BenchmarkMarketplaceItemResponse)
def approve_benchmark_marketplace_item(
    item_id: str,
    _: dict = Depends(require_user),
) -> BenchmarkMarketplaceItemResponse:
    try:
        return _marketplace_item_response(benchmark_marketplace_service.approve(item_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Marketplace item not found") from exc


@router.post("/benchmark-marketplace/items/{item_id}/reject", response_model=BenchmarkMarketplaceItemResponse)
def reject_benchmark_marketplace_item(
    item_id: str,
    _: dict = Depends(require_user),
) -> BenchmarkMarketplaceItemResponse:
    try:
        return _marketplace_item_response(benchmark_marketplace_service.reject(item_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Marketplace item not found") from exc


@router.post("/benchmark-marketplace/items/{item_id}/apply", response_model=BenchmarkMarketplaceItemResponse)
def apply_benchmark_marketplace_item(
    item_id: str,
    _: dict = Depends(require_user),
) -> BenchmarkMarketplaceItemResponse:
    try:
        return _marketplace_item_response(benchmark_marketplace_service.apply(item_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Marketplace item not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/vulnerability-marketplace", response_model=list[VulnerabilityMarketplaceItemResponse])
def vulnerability_marketplace(_: dict = Depends(require_user)) -> list[VulnerabilityMarketplaceItemResponse]:
    return [_vulnerability_item_response(item) for item in vulnerability_marketplace_service.list_items()]


@router.post("/vulnerability-marketplace/scan", response_model=VulnerabilityMarketplaceScanResponse)
def scan_vulnerability_marketplace(
    payload: VulnerabilityMarketplaceScanRequest | None = None,
    _: dict = Depends(require_user),
) -> VulnerabilityMarketplaceScanResponse:
    result = vulnerability_marketplace_service.scan(payload.source_ids if payload else None)
    return _vulnerability_scan_response(result)


@router.post("/vulnerability-marketplace/items/{item_id}/approve", response_model=VulnerabilityMarketplaceItemResponse)
def approve_vulnerability_marketplace_item(
    item_id: str,
    _: dict = Depends(require_user),
) -> VulnerabilityMarketplaceItemResponse:
    try:
        return _vulnerability_item_response(vulnerability_marketplace_service.approve(item_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Marketplace item not found") from exc


@router.post("/vulnerability-marketplace/items/{item_id}/reject", response_model=VulnerabilityMarketplaceItemResponse)
def reject_vulnerability_marketplace_item(
    item_id: str,
    _: dict = Depends(require_user),
) -> VulnerabilityMarketplaceItemResponse:
    try:
        return _vulnerability_item_response(vulnerability_marketplace_service.reject(item_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Marketplace item not found") from exc


@router.post("/vulnerability-marketplace/items/{item_id}/apply", response_model=VulnerabilityMarketplaceItemResponse)
def apply_vulnerability_marketplace_item(
    item_id: str,
    _: dict = Depends(require_user),
) -> VulnerabilityMarketplaceItemResponse:
    try:
        return _vulnerability_item_response(vulnerability_marketplace_service.apply(item_id))
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Marketplace item not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


def _dashboard_response(dashboard_model: KnowledgeDashboard) -> KnowledgeDashboardResponse:
    return KnowledgeDashboardResponse(
        sources=[_source_response(source) for source in dashboard_model.sources],
        versions=[_version_response(version) for version in dashboard_model.versions],
        pending_updates=[_update_response(update) for update in dashboard_model.pending_updates],
        published_updates=[_update_response(update) for update in dashboard_model.published_updates],
        engine_summary=dashboard_model.engine_summary,
    )


def _scan_response(result: KnowledgeRunResult) -> KnowledgeScanResponse:
    return KnowledgeScanResponse(
        scanned_sources=result.scanned_sources,
        updates_detected=result.updates_detected,
        auto_published=result.auto_published,
        pending_approval=result.pending_approval,
        updates=[_update_response(update) for update in result.updates],
    )


def _source_response(source: TrustedKnowledgeSource) -> KnowledgeSourceResponse:
    return KnowledgeSourceResponse(
        id=source.id,
        name=source.name,
        source_type=source.source_type,
        url=source.url,
        approval_mode=source.approval_mode,
        trust_level=source.trust_level,
        enabled=source.enabled,
        import_mode=source.import_mode,
        update_status=source.update_status,
        access_notes=source.access_notes,
    )


def _version_response(version: KnowledgeVersion) -> KnowledgeVersionResponse:
    return KnowledgeVersionResponse(
        id=version.id,
        source_id=version.source_id,
        title=version.title,
        version=version.version,
        content_hash=version.content_hash,
        published_at=version.published_at.isoformat(),
        summary=version.summary,
        keywords=list(version.keywords),
    )


def _update_response(update: KnowledgeUpdate) -> KnowledgeUpdateResponse:
    return KnowledgeUpdateResponse(
        id=update.id,
        source_id=update.source_id,
        document_title=update.document_title,
        previous_version=update.previous_version,
        new_version=update.new_version,
        status=update.status,
        discovered_at=update.discovered_at.isoformat(),
        change_summary=update.change_summary,
        impact_summary=update.impact_summary,
        added_controls=update.added_controls,
        modified_controls=update.modified_controls,
        removed_controls=update.removed_controls,
        keywords=list(update.keywords),
    )


def _marketplace_scan_response(result: BenchmarkMarketplaceScanResult) -> BenchmarkMarketplaceScanResponse:
    return BenchmarkMarketplaceScanResponse(
        scanned_sources=result.scanned_sources,
        downloaded=result.downloaded,
        failed=result.failed,
        pending_review=result.pending_review,
        items=[_marketplace_item_response(item) for item in result.items],
    )


def _marketplace_item_response(item: BenchmarkMarketplaceItem) -> BenchmarkMarketplaceItemResponse:
    return BenchmarkMarketplaceItemResponse(
        id=item.id,
        source_id=item.source_id,
        name=item.name,
        url=item.url,
        status=item.status,
        checksum=item.checksum,
        downloaded_at=item.downloaded_at,
        raw_path=item.raw_path,
        size_bytes=item.size_bytes,
        error=item.error,
    )


def _vulnerability_scan_response(result: VulnerabilityMarketplaceScanResult) -> VulnerabilityMarketplaceScanResponse:
    return VulnerabilityMarketplaceScanResponse(
        scanned_sources=result.scanned_sources,
        downloaded=result.downloaded,
        failed=result.failed,
        pending_review=result.pending_review,
        items=[_vulnerability_item_response(item) for item in result.items],
    )


def _vulnerability_item_response(item: VulnerabilityMarketplaceItem) -> VulnerabilityMarketplaceItemResponse:
    return VulnerabilityMarketplaceItemResponse(
        id=item.id,
        source_id=item.source_id,
        name=item.name,
        url=item.url,
        status=item.status,
        checksum=item.checksum,
        downloaded_at=item.downloaded_at,
        raw_path=item.raw_path,
        size_bytes=item.size_bytes,
        record_count=item.record_count,
        applied_records=item.applied_records,
        error=item.error,
    )
