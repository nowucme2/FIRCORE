"""What to fix first.

A control's severity says how bad the condition is in general. It does not say
how bad *this instance* is, and it never varies: measured across seven real
exports, no control ever published two different severities. So the CBE
FortiGate handed a client 231 High findings drawn from four distinct controls,
with an `rsh` rule between two internal subnets rated exactly like an HTTP rule
heading out of the estate.

A risk rating is that severity placed in context:

    priority = impact(severity) x exposure(where the subject sits) + ease

``exposure`` comes from :mod:`frr.application.exposure` and is only ever
applied where the export actually places the subject; an undetermined subject
is scored as if internal rather than inflated, and says so, because a priority
nobody can justify from the evidence is worse than no priority at all.
"""

from __future__ import annotations

from dataclasses import dataclass

from frr.domain.findings import Severity


#: How bad the condition is, before context.
_IMPACT_SCORE = {
    # Set above the P1 floor on purpose: an account that authenticates with no
    # password is a fix-first item on an air-gapped device too, so a critical
    # control must not need an exposure weighting to reach P1.
    Severity.CRITICAL: 120,
    Severity.HIGH: 75,
    Severity.MEDIUM: 45,
    Severity.LOW: 20,
    Severity.INFO: 8,
}

#: How much the subject's position changes that. Internet-facing is the only
#: multiplier above 1.25: it is the difference between a weakness reachable by
#: anyone and one that needs a foothold first.
_EXPOSURE_FACTOR = {
    "internet": 1.6,
    "untrusted": 1.25,
    "internal": 1.0,
    "undetermined": 1.0,
}

#: How much work the attacker needs, as a flat adjustment rather than a
#: multiplier: ease changes the urgency of a weakness, not its size.
_EASE_BONUS = {"trivial": 18, "easy": 10, "moderate": 0, "difficult": -10}

_BANDS = ((110, "P1"), (70, "P2"), (35, "P3"))

_BAND_MEANING = {
    "P1": "Fix first — high impact and reachable across a trust boundary.",
    "P2": "Plan now — significant impact, or an easy weakness on an exposed path.",
    "P3": "Schedule — real but either contained or hard to exploit.",
    "P4": "Housekeeping — hygiene and record-keeping.",
}


@dataclass(frozen=True)
class RiskRating:
    """The priority of one finding instance, and the reasoning for it."""

    band: str
    score: int
    severity: str
    exposure: str
    exposure_direction: str
    ease: str
    fix: str
    rationale: tuple[str, ...] = ()

    @property
    def meaning(self) -> str:
        return _BAND_MEANING[self.band]


def rate(
    severity: Severity,
    ease: str,
    fix: str,
    exposure_level: str = "undetermined",
    exposure_direction: str = "unknown",
    exposure_reasons: tuple[str, ...] = (),
) -> RiskRating:
    base = _IMPACT_SCORE.get(severity, 20)
    factor = _EXPOSURE_FACTOR.get(exposure_level, 1.0)
    score = int(round(base * factor + _EASE_BONUS.get(ease, 0)))
    band = next((name for floor, name in _BANDS if score >= floor), "P4")

    rationale = [f"{severity.value.title()} impact scores {base}."]
    if exposure_level == "undetermined":
        rationale.append(
            "The export does not place this subject relative to the trust boundary, "
            "so no exposure weighting is applied and the priority may be understated."
        )
    elif factor != 1.0:
        rationale.append(
            f"Reachable from {'the internet' if exposure_level == 'internet' else 'an untrusted zone'}"
            f"{f' ({exposure_direction})' if exposure_direction not in {'unknown', 'internal'} else ''}"
            f", weighting x{factor}."
        )
    else:
        rationale.append("Contained within the internal network, so no exposure weighting.")
    if _EASE_BONUS.get(ease, 0):
        verb = "raises" if _EASE_BONUS[ease] > 0 else "lowers"
        rationale.append(f"Exploitation is rated {ease}, which {verb} the priority by {abs(_EASE_BONUS[ease])}.")
    rationale.extend(exposure_reasons[:2])
    return RiskRating(
        band=band,
        score=score,
        severity=severity.value,
        exposure=exposure_level,
        exposure_direction=exposure_direction,
        ease=ease,
        fix=fix,
        rationale=tuple(rationale),
    )
