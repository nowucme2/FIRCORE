"""Logging: per-rule traffic logging, global logging and syslog severity."""

from frr.application.checks.base import DeterministicCheck, describe_policy
from frr.application.exposure import ContextExposure, ExposureEngine
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import Evidence, Finding, Severity

#: A rule a manager expanded into hundreds of entries would otherwise carry
#: hundreds of evidence lines.  Enough are listed to prove the finding and to
#: locate it in the config; the rest are counted.
_LOGGING_EVIDENCE_LIMIT = 5


class _RuleLoggingCheck(DeterministicCheck):
    """A rule the device evaluates that records nothing about what it matched.

    Two controls are this shape -- FRR-LOG-001 for allow rules, FRR-POLICY-005
    for deny rules -- and a Firepower-managed ASA shows why neither can simply
    look for a missing keyword.  That chassis parsed into 3358 permit entries
    and 48 deny entries without one, and almost none was a demonstrated
    failure: 88 belonged to route-map match lists that filter routes rather
    than packets, the permit entries were generated from 1154 written rules
    whose logging setting the manager holds and does not export, and 26 of the
    deny entries state their setting outright in ``event-log``.

    So three conditions separate a rule that fails from an entry that merely
    lacks a keyword: the list must be bound to a traffic path, the rule is
    reported once however many entries a manager expanded it into, and where
    the export cannot show the setting the finding says it could not verify
    rather than that the rule failed.

    A fourth judgement decides what each finding is worth.  A rule the export
    places wholly inside the network is rated low: the condition is identical,
    but it is a record-keeping gap rather than an unrecorded path across a
    trust boundary, and a reader handed 1,132 of the first at the priority of
    the 8 of the second cannot tell which to start with.

    Where one entry is one rule and the export states the setting -- FortiOS,
    PAN-OS, Junos, Sophos, a hand-written ACL -- only that last judgement
    applies and the controls report what they always reported.
    """

    #: The rule actions this control assesses.
    actions: frozenset[str] = frozenset()
    #: What the finding says the rule does, where the export states the setting.
    condition: str = ""
    #: What follows "If it does not, ..." where the export does not state it.
    unverified_consequence: str = ""

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        exposure_engine = ExposureEngine()
        context_exposure = exposure_engine.context_exposure(model)
        findings: list[Finding] = []
        #: Entries a manager expanded from one written rule, keyed by that
        #: rule, so the rule is reported once however many entries it became.
        grouped: dict[str, list[SecurityPolicy]] = {}
        for policy in model.security_policies:
            if policy.disabled or policy.action not in self.actions:
                continue
            # A list the device does not bind to a traffic path never sees a
            # packet, so it has no traffic to record.
            if not policy.enforced:
                continue
            if policy.logging_enabled:
                continue
            if policy.rule_uid:
                grouped.setdefault(policy.rule_uid, []).append(policy)
                continue
            findings.append(
                self._finding_for(policy, [policy], exposure_engine, context_exposure)
            )
        for entries in grouped.values():
            findings.append(
                self._finding_for(entries[0], entries, exposure_engine, context_exposure)
            )
        return findings

    def _exposure_level(
        self,
        entries: list["SecurityPolicy"],
        exposure_engine: ExposureEngine,
        context_exposure: ContextExposure,
    ) -> str:
        """Where the rule sits, taking the most exposed entry it expanded into.

        A rule reported once for 95 generated entries is only as contained as
        its least contained entry, and a rule the export cannot place is never
        treated as internal -- assuming containment would quietly downgrade a
        real exposure, which is the one mistake this rating must not make.
        """
        levels = {
            exposure_engine.rule_exposure(entry, context_exposure).level for entry in entries
        }
        for level in ("internet", "untrusted", "undetermined"):
            if level in levels:
                return level
        return "internal"

    def _finding_for(
        self,
        policy: SecurityPolicy,
        entries: list["SecurityPolicy"],
        exposure_engine: ExposureEngine,
        context_exposure: ContextExposure,
    ) -> Finding:
        evidence = [
            Evidence(location=entry.id, detail=describe_policy(entry))
            for entry in entries[:_LOGGING_EVIDENCE_LIMIT]
        ]
        if len(entries) > _LOGGING_EVIDENCE_LIMIT:
            evidence.append(
                Evidence(
                    location=policy.rule_uid or policy.id,
                    detail=(
                        f"{len(entries)} configuration entries were generated from this rule; "
                        f"the first {_LOGGING_EVIDENCE_LIMIT} are listed."
                    ),
                )
            )
        finding = self.finding(
            finding_id=f"{self.id}:{policy.rule_uid or policy.id}",
            evidence=evidence,
            title_values={"policy_name": policy.name},
            target_values=self.policy_target(policy),
        )
        containment = (
            " Both sides of this rule are inside the network, so the gap is a record-keeping "
            "one rather than an unrecorded path across a trust boundary."
            if self._exposure_level(entries, exposure_engine, context_exposure) == "internal"
            else ""
        )
        if containment:
            finding = finding.model_copy(
                update={
                    "severity": Severity.LOW,
                    "description": f"{self.condition}{containment}",
                }
            )
        if policy.logging_observable:
            return finding
        # The keyword is absent from every entry a manager generates, whether
        # the rule logs or not, so its absence proves nothing.  Saying the rule
        # fails would assert what the file cannot show.
        return finding.model_copy(
            update={
                "title": f"Rule logging could not be verified: {policy.name}",
                "description": (
                    "This rule was generated by a central manager, which holds the logging "
                    "setting and does not write it into the device export. Whether matching "
                    "traffic is recorded cannot be determined from this file." + containment
                ),
                "assessment_status": "manual_validation",
                "evidence_basis": "not_observable",
                "requires_manual_validation": True,
                "impact_override": (
                    "If the managing console records connections for this rule, the rule meets "
                    "the control and no change is needed. If it does not, "
                    f"{self.unverified_consequence} and an incident that travelled this path "
                    "cannot be reconstructed."
                ),
                "recommendation_override": (
                    "This is a verification step, not a change. Open the access control policy in "
                    "the managing console, select this rule, and read its logging setting: "
                    "connections must be logged at end of connection and sent to the approved "
                    "collector. One check settles every rule in the same policy. Change the "
                    "setting only where that check shows logging is off."
                ),
            }
        )


class MissingRuleLoggingCheck(_RuleLoggingCheck):
    id = "FRR-LOG-001"
    actions = frozenset({"allow"})
    condition = "An enabled allow rule does not record matching traffic."
    unverified_consequence = (
        "traffic the rule permits leaves no record, so its business need cannot be revalidated"
    )


class WeakSyslogSeverityCheck(DeterministicCheck):
    """Report a log destination configured to discard security-relevant events.

    Cisco severities run 0 (emergency) to 7 (debug) and a destination keeps
    everything at or below its number.  Authentication failures and
    configuration changes are logged at 5 (notification) and 6
    (informational), so a remote collector below 6, or a local destination
    below 5, silently drops the record an investigation would need.
    """

    id = "FRR-LOG-003"
    scope = "device"

    #: Local destinations (console, terminal, buffer) are read by whoever is
    #: logged in and are often turned down deliberately; below notifications
    #: they lose configuration-change records.
    _MINIMUM = 5
    #: A remote collector is the record an investigation relies on.  Failed
    #: administrator logins are severity 6 on Cisco (ASA 113015, 605004) and on
    #: most platforms, so a collector at 5 keeps the success and drops the
    #: failure.  CIS and Nipper both require informational for syslog hosts.
    _REMOTE_MINIMUM = 6
    _REMOTE = ("host ", "loghost ", "syslog ", "server ")

    def _minimum(self, destination: str) -> int:
        name = destination.lower()
        remote = name == "trap" or name.startswith(self._REMOTE)
        return self._REMOTE_MINIMUM if remote else self._MINIMUM

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        weak = {
            destination: level
            for destination, level in model.syslog.severities.items()
            if level < self._minimum(destination)
        }
        if not weak:
            return []
        detail = ", ".join(
            f"{name} at severity {level} (needs {self._minimum(name)})" for name, level in sorted(weak.items())
        )
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="syslog.severities",
                        detail=f"Log destination(s) below the required severity: {detail}.  "
                        "Configuration changes are recorded at severity 5 and failed logins at "
                        "severity 6, and will not reach these destinations.",
                    )
                ],
            )
        ]


class GlobalLoggingNotConfirmedCheck(DeterministicCheck):
    id = "FRR-LOG-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or model.logging.enabled:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="logging", detail="Global logging destination not extracted")],
            )
        ]


class SuppressedTrafficLoggingCheck(DeterministicCheck):
    """Report a device that is told not to emit the events recording traffic.

    Logging being switched on and a collector being configured does not mean
    traffic is recorded.  Suppression is a separate setting, so a device can
    ship authentication and VPN events to a collector all day and keep no
    record of a single packet it passed or dropped.  That is one fact about the
    device, and it is proved by the lines that configure the suppression --
    not by reading a per-rule keyword, which cannot show it either way.
    """

    id = "FRR-LOG-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        suppressed = model.logging.suppressed_traffic_events
        if not suppressed:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="logging",
                        detail=f"Suppressed by configuration: {event}",
                    )
                    for event in suppressed
                ],
                title_values={"event_count": str(len(suppressed))},
            )
        ]


class DenyRuleMissingLoggingCheck(_RuleLoggingCheck):
    """The deny half of the same control shape as ``FRR-LOG-001``.

    It reported one finding per configuration entry, assessed lists the device
    binds to nothing, and stated that logging "is disabled" wherever a keyword
    was absent.  On the Firepower-managed ASA that published 51 findings for
    38 written deny rules, 23 of which say in the export itself -- in
    ``event-log flow-start`` -- that they do log.
    """

    id = "FRR-POLICY-005"
    actions = frozenset({"deny"})
    condition = "An enabled deny rule does not record the traffic it blocks."
    unverified_consequence = (
        "traffic the rule blocks leaves no record, so what was attempted against it "
        "cannot be shown"
    )
