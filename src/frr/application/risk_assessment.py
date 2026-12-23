"""Assigns a risk rating to every finding and builds the fix-first ordering.

Runs after explanation, in the same place and for the same reason as the
observation builder: everything a reader should see belongs on the review
result, so the report, the web UI and the API all order findings identically.

A finding is matched to its subject by evidence location, so a rule finding is
rated with that rule's exposure and a device finding -- a banner, an NTP
baseline -- is rated on severity and ease alone. Device controls are not given
an exposure weighting they cannot justify.
"""

from __future__ import annotations

import collections
import re

from frr.application.exposure import ExposureEngine, RuleExposure
from frr.application.risk import _BAND_MEANING, rate
from frr.application.rule_catalog import RuleCatalog
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import (
    ExplainedFinding,
    FindingRisk,
    RiskMatrixCell,
    RiskPriorityItem,
    RiskSummary,
    Severity,
)

_CONTROL = re.compile(r"(FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*)")

_BASIS = (
    "Priority is the control's severity weighted by where the export places the subject "
    "(internet-facing x1.6, untrusted zone x1.25, internal x1.0) and adjusted for how much "
    "work exploitation takes. A subject the export cannot place is scored as internal and "
    "says so, so its priority may be understated rather than invented."
)


class RiskAssessmentBuilder:
    def __init__(self, catalog: RuleCatalog | None = None) -> None:
        self.catalog = catalog or RuleCatalog.load()
        self.exposure_engine = ExposureEngine()

    def assign(
        self,
        findings: list[ExplainedFinding],
        contexts: list[CommonFirewallModel],
        expanded: list[CommonFirewallModel],
    ) -> RiskSummary:
        exposures = self._rule_exposures(contexts, expanded)
        for finding in findings:
            finding.risk = self._rate(finding, exposures)
        return self._summarize(findings)

    # -- exposure ------------------------------------------------------------

    def _rule_exposures(
        self,
        contexts: list[CommonFirewallModel],
        expanded: list[CommonFirewallModel],
    ) -> dict[str, RuleExposure]:
        resolved = {
            policy.id: policy for context in expanded for policy in context.security_policies
        }
        exposures: dict[str, RuleExposure] = {}
        for context in contexts:
            context_exposure = self.exposure_engine.context_exposure(context)
            for policy in context.security_policies:
                subject = resolved.get(policy.id, policy)
                exposures[policy.id] = self.exposure_engine.rule_exposure(subject, context_exposure)
        return exposures

    def _exposure_for(self, finding: ExplainedFinding, exposures: dict[str, RuleExposure]) -> RuleExposure | None:
        for evidence in finding.evidence:
            location = evidence.location or ""
            match = exposures.get(location)
            if match is not None:
                return match
            # Reachability evidence prefixes the rule id; policy evidence may
            # carry a trailing attribute.
            for rule_id, exposure in exposures.items():
                if location.endswith(rule_id) or location.startswith(f"{rule_id}."):
                    return exposure
        return None

    # -- rating --------------------------------------------------------------

    def _rate(self, finding: ExplainedFinding, exposures: dict[str, RuleExposure]) -> FindingRisk:
        match = _CONTROL.search(finding.id)
        definition = self.catalog.rules.get(match.group(1)) if match else None
        ease = definition.ease if definition else "moderate"
        fix = definition.fix if definition else "planned"
        exposure = self._exposure_for(finding, exposures)
        rating = rate(
            severity=finding.severity if isinstance(finding.severity, Severity) else Severity(finding.severity),
            ease=ease,
            fix=fix,
            exposure_level=exposure.level if exposure else "undetermined",
            exposure_direction=exposure.direction if exposure else "unknown",
            exposure_reasons=exposure.reasons if exposure else (),
        )
        band = rating.band
        rationale = list(rating.rationale)
        if finding.priority_reduced_because:
            # One band, never more, and never down to housekeeping: P1->P2, P2->P3.
            lowered = {"P1": "P2", "P2": "P3"}.get(band, band)
            if lowered != band:
                rationale.append(finding.priority_reduced_because)
                band = lowered
        return FindingRisk(
            band=band,
            score=rating.score,
            meaning=_BAND_MEANING[band],
            severity=rating.severity,
            exposure=rating.exposure,
            exposure_direction=rating.exposure_direction,
            ease=rating.ease,
            fix=rating.fix,
            rationale=rationale,
        )

    # -- summary -------------------------------------------------------------

    def _summarize(self, findings: list[ExplainedFinding]) -> RiskSummary:
        bands = collections.Counter(f.risk.band for f in findings if f.risk)
        exposure = collections.Counter(f.risk.exposure for f in findings if f.risk)
        matrix = collections.Counter(
            (f.risk.severity, f.risk.ease) for f in findings if f.risk
        )
        # One row per control, carrying its worst instance and how many there
        # are: a client acts on "this control, on these rules", not on 231
        # separate lines that say the same thing.
        grouped: dict[str, list[ExplainedFinding]] = collections.defaultdict(list)
        for finding in findings:
            if not finding.risk:
                continue
            match = _CONTROL.search(finding.id)
            grouped[match.group(1) if match else finding.id].append(finding)
        priorities = []
        for key, group in grouped.items():
            worst = max(group, key=lambda item: item.risk.score)
            priorities.append(
                RiskPriorityItem(
                    finding_id=key,
                    title=worst.title,
                    band=worst.risk.band,
                    score=worst.risk.score,
                    severity=worst.risk.severity,
                    exposure=worst.risk.exposure,
                    exposure_direction=worst.risk.exposure_direction,
                    fix=worst.risk.fix,
                    instances=len(group),
                    instances_at_band=sum(1 for item in group if item.risk.band == worst.risk.band),
                    where=worst.context_name or worst.device_name or "",
                )
            )
        priorities.sort(key=lambda item: (-item.score, item.finding_id))
        return RiskSummary(
            band_counts=dict(sorted(bands.items())),
            exposure_counts=dict(sorted(exposure.items())),
            matrix=[
                RiskMatrixCell(severity=severity, ease=ease, count=count)
                for (severity, ease), count in sorted(matrix.items())
            ],
            priorities=priorities,
            basis=_BASIS,
        )
