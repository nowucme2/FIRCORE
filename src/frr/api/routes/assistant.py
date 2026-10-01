import json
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


def _cached_review(user: dict, review_id: str):
    key = (user["sub"], review_id)
    if key in _REVIEWS:
        _REVIEWS.move_to_end(key)
        return _REVIEWS[key]
    from frr.application.rule_positions import apply_positions

    result = apply_positions(load_review(user, review_id).result)
    _REVIEWS[key] = result
    while len(_REVIEWS) > 6:
        _REVIEWS.popitem(last=False)
    return result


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
