"""The one order severities are ranked in.

The same list was re-declared in a dozen places -- `report_generator.py`,
`action_tracker.py`, `analyst_assistant.py`, `review_history.py`, `app.js` --
and while the values agreed, nothing held them to it. Ordering now reads from
here so a finding cannot be ranked one way in the workspace and another in the
report.

Critical, high and medium are the remediation plan; low and informational are
kept for completeness. `is_actionable` is that split, named once.
"""

SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

ACTIONABLE_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium"})

_UNKNOWN_RANK = len(SEVERITY_ORDER)


def severity_rank(value: object) -> int:
    """Position in `SEVERITY_ORDER`; anything unrecognised sorts last.

    Accepts the plain string or a `Severity` enum member, because findings
    carry the enum and the serialized API payload carries the string.
    """
    text = getattr(value, "value", value)
    try:
        return SEVERITY_ORDER.index(str(text).strip().lower())
    except ValueError:
        return _UNKNOWN_RANK


def is_actionable(value: object) -> bool:
    """True where the finding belongs in the remediation plan."""
    text = getattr(value, "value", value)
    return str(text).strip().lower() in ACTIONABLE_SEVERITIES


def worst_severity(values: object) -> str:
    """The most severe of several, or "info" when none is recognised."""
    ranked = sorted(values, key=severity_rank)
    if not ranked:
        return "info"
    best = ranked[0]
    text = str(getattr(best, "value", best)).strip().lower()
    return text if severity_rank(text) < _UNKNOWN_RANK else "info"
