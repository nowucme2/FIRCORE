import json
import threading
from collections import OrderedDict
from urllib import error, request

from fastapi import APIRouter, Depends

from frr.api.dependencies import require_user
from frr.api.routes.dashboard import load_review
from frr.api.schemas import AssistantRequest, AssistantResponse
from frr.application.ai_assistance import AiAssistanceService, ChatTurn, configured_ai_provider
from frr.core.config import settings

router = APIRouter()


@router.post("/ask", response_model=AssistantResponse)
def ask(payload: AssistantRequest, user: dict = Depends(require_user)) -> AssistantResponse:
    result = payload.result
    if result is None and payload.review_id:
        result = _cached_review(user, payload.review_id)
    from frr.application.rule_positions import vendor_scope

    history = [ChatTurn(role=turn.role, content=turn.content) for turn in payload.history]
    with vendor_scope(getattr(result, "vendor", None)):
        return AssistantResponse(
            **AiAssistanceService(provider=configured_ai_provider())
            .answer(
                result, payload.question, history=history,
                focus_finding_id=payload.focus_finding_id,
                mode=payload.mode if payload.mode in {"auto", "facts", "ai"} else "auto",
            )
            .model_dump()
        )


#: A conversation asks several questions of one review; parsing a large stored
#: review each time would dominate the answer time. Keyed by caller and review.
_REVIEWS: "OrderedDict[tuple[str, str], object]" = OrderedDict()


_REVIEWS_LOCK = threading.Lock()
_LOADING: dict[tuple[str, str], threading.Lock] = {}


def _cached_review(user: dict, review_id: str):
    """One parse per review, however many requests ask for it at once.

    Opening a review fires the query list and several queries together. With
    no lock each missed the cache and parsed the stored review itself: on a
    227 MB FTD review four parses ran side by side, the server grew to 6 GB
    and stopped answering anyone. The first request now loads; the rest wait
    for its copy.
    """
    key = (user["sub"], review_id)
    with _REVIEWS_LOCK:
        if key in _REVIEWS:
            _REVIEWS.move_to_end(key)
            return _REVIEWS[key]
        loading = _LOADING.setdefault(key, threading.Lock())
    with loading:
        with _REVIEWS_LOCK:
            if key in _REVIEWS:
                return _REVIEWS[key]
        from frr.application.rule_positions import apply_positions

        try:
            result = apply_positions(load_review(user, review_id).result)
            _remember(key, result)
        finally:
            with _REVIEWS_LOCK:
                _LOADING.pop(key, None)
        return result


#: Rules plus findings the cache may hold. A parsed 16,000-rule FTD review
#: takes 1.6 GB, and six of them at once took a 7 GB machine out of memory, so
#: the cache is bounded by size, not count. The newest review always stays.
_CACHE_WEIGHT = 40_000


def _weight(result) -> int:
    contexts = result.inventory_contexts or [result.inventory]
    return len(result.findings) + sum(len(context.security_policies) for context in contexts if context)


def _remember(key: tuple[str, str], result) -> None:
    with _REVIEWS_LOCK:
        _REVIEWS[key] = result
        _REVIEWS.move_to_end(key)
        while len(_REVIEWS) > 1 and (
            len(_REVIEWS) > 6 or sum(_weight(item) for item in _REVIEWS.values()) > _CACHE_WEIGHT
        ):
            _REVIEWS.popitem(last=False)


def remember_opened_review(user: dict, review_id: str, result) -> None:
    """Keep the review the browser just opened for the queries it asks next.

    The Relations view asks its questions right after the review opens; reading
    the stored review again for them doubled the memory a large review needs.
    """
    from frr.application.rule_positions import apply_positions

    _remember((user["sub"], review_id), apply_positions(result))


@router.get("/status")
def assistant_status(_: dict = Depends(require_user)) -> dict[str, object]:
    if settings.ai_enabled and settings.ai_provider.lower() == "bedrock":
        try:
            import anthropic  # noqa: F401
            sdk = True
        except ImportError:
            sdk = False
        return {
            "configured": True,
            "available": sdk,
            "provider": "bedrock",
            "model": settings.bedrock_model,
            "detail": (
                f"Claude on Amazon Bedrock ({settings.ai_region or 'default region'})."
                if sdk else "Install the Bedrock SDK: pip install 'anthropic[bedrock]'."
            ),
        }
    configured = settings.ai_enabled and settings.ai_provider.lower() == "ollama"
    available = False
    detail = "Local AI is disabled."
    if configured:
        try:
            with request.urlopen(f"{settings.ai_base_url.rstrip('/')}/api/tags", timeout=3) as response:
                models = json.loads(response.read().decode("utf-8")).get("models", [])
            available = any(
                item.get("name") == settings.ai_model or item.get("model") == settings.ai_model
                for item in models
            )
            detail = "Local AI is ready." if available else "Configured model is not installed."
        except (error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
            detail = "Ollama is not reachable."
    return {
        "configured": configured,
        "available": available,
        "provider": settings.ai_provider,
        "model": settings.ai_model if configured else None,
        "detail": detail,
    }
