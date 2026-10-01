import re

from frr.application.review_query import ReviewQuery
from frr.application.rule_positions import policy_ref
from frr.domain.findings import ReviewResult


class AnalystAssistant:
    CONCEPTS = {
        "snmp": ("SNMP (Simple Network Management Protocol) lets monitoring systems collect device status and operational information. SNMPv1 and SNMPv2c use community strings and do not provide strong protection; SNMPv3 should be preferred with authentication, encryption, and access restricted to approved monitoring systems."),
        "ntp": ("NTP (Network Time Protocol) synchronizes device clocks. Accurate time is important for trustworthy logs, alert correlation, certificate validation, and investigations."),
        "aaa": ("AAA means Authentication, Authorization, and Accounting. It verifies administrator identity, controls permitted actions, and records activity for accountability."),
        "nat": ("NAT (Network Address Translation) rewrites addresses as traffic crosses a firewall. It is not a replacement for an explicit security policy."),
        "vpn": ("A VPN creates an authenticated and encrypted connection across an untrusted network. Firewall reviews check its peers, permitted networks, and cryptographic settings."),
        "telnet": ("Telnet provides remote command-line access without encrypting credentials or session data. Secure management should normally use SSH from approved networks instead."),
        "shadowing": ("A rule is **shadowed** when an earlier rule matches all of its traffic, so the device never reaches it: the later rule has no effect, and if its action differs, what the rulebase appears to say is not what it does. A **partial shadow** covers only part of the later rule's traffic."),
        "dmz": ("A **DMZ** (demilitarised zone) is a segment for systems that must be reachable from untrusted networks -- web, mail, VPN gateways -- kept apart from the internal network, so a compromise there does not give direct access inside."),
        "any-any": ("An **any/any** rule places no limit on source or destination (and, in its worst form, service). It matches before every narrower rule below it, so segmentation stops being enforced for whatever it covers."),
        "least privilege": ("**Least privilege** for a firewall means each rule allows only the sources, destinations and services a documented business need requires, and nothing broader."),
        "priority": ("FICORE's **priority** (P1-P4) places a finding's severity where the rule actually sits: internet-facing and untrusted exposure raise it, internal-only and hard-to-exploit conditions lower it. **P1** = fix first, **P2** = plan now, **P3** = schedule, **P4** = housekeeping."),
        "zone": ("A **zone** is a named group of interfaces with the same trust level (LAN, WAN, DMZ...). Rules are written between zones, so the zone pair says which trust boundary a rule crosses."),
    }

    def answer(self, result: ReviewResult, question: str, focus_finding_id: str | None = None) -> str:
        normalized = question.lower().strip()
        if not normalized:
            return "Ask about findings, compliance, remediation, inventory, checklist results, or relationships."
        if any(term in normalized for term in ("action tracker", "manual task", "validation status", "assessor task")):
            return self._action_tracker_answer(result, normalized)
        query = ReviewQuery(result)
        # The finding open on screen, or a rule named in the question, is the
        # most specific thing a question can be about.
        focused = query.focused(normalized, focus_finding_id)
        if focused:
            return focused
        rule = query.mentioned_rule(normalized)
        if rule is not None and not re.search(r"\b(list|show all|how many)\b", normalized):
            return query.explain_rule(rule)
        rulebase = query.mentioned_rulebase(normalized)
        if rulebase and not query.wanted_services(normalized)[0]:
            return query.explain_rulebase(rulebase)
        concept = self._requested_concept(normalized)
        if concept:
            return self._concept_answer(result, concept)
        answered = query.answer(normalized)
        if answered:
            return answered
        # These questions operate on the complete deterministic review model,
        # not only on the finding list.  Keep the query layer deterministic so
        # an optional LLM can explain or reformat the same facts safely.
        if any(term in normalized for term in ("list", "show", "display", "which", "what are")):
            requested = self._list_answer(result, normalized)
            if requested:
                return requested
        if any(term in normalized for term in ("sort", "order", "rank", "top ")):
            requested = self._sorted_answer(result, normalized)
            if requested:
                return requested
        if any(term in normalized for term in ("coverage", "not parsed", "unsupported", "manual")):
            return self._coverage_answer(result)
        if any(term in normalized for term in ("topology", "segment", "vlan")):
            return self._topology_answer(result)
        if any(term in normalized for term in ("reachability", "reachable", "traffic path", "exposure")):
            return self._reachability_answer(result)
        if any(term in normalized for term in ("conflict", "shadow", "duplicate", "overlap")):
            return self._conflict_answer(result)
        if any(term in normalized for term in ("benchmark", "standard", "baseline", "kb", "knowledge")):
            return self._benchmark_answer(result)
        if any(term in normalized for term in ("pci", "nist", "cis", "compliance", "control")):
            return self._compliance_answer(result, normalized)
        if any(term in normalized for term in ("remediate", "remediation", "recommend", "fix")):
            return self._remediation_answer(result)
        if any(term in normalized for term in ("inventory", "asset", "interface", "zone", "route")):
            return self._inventory_answer(result)
        if any(term in normalized for term in ("relationship", "connect", "linked", "path")):
            return self._relationship_answer(result)
        if any(term in normalized for term in ("checklist", "custom check", "custom")):
            return self._checklist_answer(result)
        if any(term in normalized for term in ("critical", "high", "medium", "low", "severity", "risk")):
            return self._severity_answer(result, normalized)
        if any(term in normalized for term in ("telnet", "http", "snmp", "management")):
            return self._management_answer(result, normalized)
        return self._summary_answer(result)

    def _list_answer(self, result: ReviewResult, question: str) -> str | None:
        # Preserve specialized views such as compliance and remediation when
        # the user phrases them as "which findings ...".
        if any(term in question for term in ("pci", "nist", "cis", "compliance", "control")):
            return None
        if "finding" in question or "issue" in question or "risk" in question:
            return self._finding_list(self._filtered_findings(result, question))
        if "interface" in question:
            items = result.inventory.interfaces
            if not items:
                return "No interfaces were extracted from this review."
            return "\n".join(
                f"{i + 1}. {item.name} | zone={item.zone or 'unknown'} | "
                f"vlan={item.vlan_id if item.vlan_id is not None else 'unknown'} | "
                f"address={item.ip_address or 'unknown'}"
                for i, item in enumerate(items)
            )
        if "zone" in question:
            return "Zones: " + (", ".join(result.inventory.zones) or "none extracted")
        if "policy" in question or "policies" in question or "rule" in question:
            policies = result.inventory.security_policies
            if not policies:
                return "No security policies were extracted from this review."
            return "\n".join(
                f"{i + 1}. {p.name} | action={p.action} | rule {policy_ref(p) or 'unknown'} | "
                f"rulebase={p.rulebase_name or 'unknown'}"
                for i, p in enumerate(policies)
            )
        if "benchmark" in question or "standard" in question:
            return self._benchmark_answer(result)
        return None

    def _filtered_findings(self, result: ReviewResult, question: str):
        severities = ("critical", "high", "medium", "low", "info")
        selected = next((s for s in severities if s in question), None)
        findings = [f for f in result.findings if not selected or f.severity.value == selected]
        return findings

    def _sorted_answer(self, result: ReviewResult, question: str) -> str | None:
        if not any(term in question for term in ("finding", "issue", "risk", "remedi")):
            return None
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings = sorted(result.findings, key=lambda f: order.get(f.severity.value, 9))
        if "reverse" in question or "lowest" in question:
            findings.reverse()
        return self._finding_list(findings)

    def _coverage_answer(self, result: ReviewResult) -> str:
        coverage = result.analysis_coverage
        gaps = "; ".join(coverage.gaps) or "none recorded"
        unsupported = "; ".join(coverage.unsupported_capabilities) or "none recorded"
        return (f"Analysis coverage: {coverage.score}/100 ({coverage.confidence}, {coverage.status}). "
                f"Detected format: {coverage.detected_format}. Gaps: {gaps}. "
                f"Unsupported or manual areas: {unsupported}.")

    def _action_tracker_answer(self, result: ReviewResult, question: str) -> str:
        tasks = result.manual_validation_tasks
        requested = next((status for status in ("pass", "fail", "open", "unable_to_verify", "not_applicable") if status in question), None)
        tasks = [task for task in tasks if task.status == requested] if requested else tasks
        if not tasks:
            return f"No {requested or ''} action-tracker items were recorded.".replace("  ", " ")
        lines = [f"{i + 1}. {task.id} | {task.status.upper()} | {task.title} | {task.context_name or task.device_name or 'unknown target'}" for i, task in enumerate(tasks[:30])]
        return f"Action tracker items ({len(tasks)}):\n" + "\n".join(lines)

    def _topology_answer(self, result: ReviewResult) -> str:
        summary = result.relationship_summary
        if not summary.topology_segments and not summary.topology_paths:
            return "No topology segments or traffic paths were extracted."
        segments = "\n".join(
            f"- {s.label} ({s.interface_name}) | vlan={s.vlan_id or 'unknown'} | "
            f"zone={s.zone or 'unknown'} | evidence={s.evidence_status}"
            for s in summary.topology_segments[:20]
        ) or "No segments extracted."
        return f"Topology segments ({len(summary.topology_segments)}):\n{segments}\n" \
            f"Traffic paths: {len(summary.topology_paths)}; unresolved: {summary.unresolved_path_count}."

    def _reachability_answer(self, result: ReviewResult) -> str:
        summary = result.reachability_summary
        if not summary.paths:
            return "No reachability paths were extracted."
        lines = [
            f"{i + 1}. {path.policy_name} | {path.action} | "
            f"status={path.status} | confidence={path.confidence} | "
            f"destination={path.destination_zone or path.destination_vlan_id or 'unknown'}"
            for i, path in enumerate(summary.paths[:20])
        ]
        return "Reachability paths:\n" + "\n".join(lines)

    def _conflict_answer(self, result: ReviewResult) -> str:
        conflicts = result.policy_conflict_summary.conflicts
        if not conflicts:
            return "No policy conflicts, shadowing, duplicates, or overlaps were detected."
        return "\n".join(
            f"{i + 1}. {c.conflict_type} | {c.earlier_policy_name} → {c.later_policy_name} | "
            f"rulebase={c.rulebase_name or 'unknown'} | confidence={c.confidence}. {c.explanation}"
            for i, c in enumerate(conflicts[:20])
        )

    _ALIASES = {
        "shadow": "shadowing", "shadowed": "shadowing", "any any": "any-any", "any/any": "any-any",
        "any to any": "any-any", "p1": "priority", "p2": "priority", "p3": "priority", "p4": "priority",
        "zones": "zone", "demilitarized zone": "dmz", "demilitarised zone": "dmz",
    }

    def _requested_concept(self, question: str) -> str | None:
        definition_intents = ("what is", "what are", "what does", "define", "meaning of", "explain")
        if not any(intent in question for intent in definition_intents):
            return None
        direct = next(
            (concept for concept in self.CONCEPTS if re.search(rf"\b{re.escape(concept)}\b", question)), None
        )
        if direct:
            return direct
        return next(
            (concept for alias, concept in self._ALIASES.items() if re.search(rf"\b{re.escape(alias)}\b", question)),
            None,
        )

    def _concept_answer(self, result: ReviewResult, concept: str) -> str:
        term = concept.split("-")[0].rstrip("ing") if concept in {"shadowing", "any-any"} else concept
        related = [finding for finding in result.findings if term in f"{finding.title} {finding.description}".lower()]
        review_context = (f" In this deterministic review, FICORE generated {len(related)} related finding(s)." if related else f" This deterministic review did not generate a finding specifically related to {concept.upper()}.")
        return self.CONCEPTS[concept] + review_context

    def _summary_answer(self, result: ReviewResult) -> str:
        if result.findings:
            return ReviewQuery(result).summary()
        return (
            f"The deterministic review found {len(result.findings)} finding(s) for "
            f"{result.vendor}. Highest severity is {self._highest_severity(result)}. "
            f"There are {len(result.compliance_summary.controls)} compliance control mapping(s), "
            f"{len(result.applied_benchmarks)} benchmark profile(s), "
            f"{result.relationship_summary.total_links} relationship link(s), and "
            f"{len(result.custom_checks)} custom checklist result(s)."
        )

    def _benchmark_answer(self, result: ReviewResult) -> str:
        if not result.applied_benchmarks:
            return "No benchmark profiles were selected for this review."
        lines = []
        for item in result.applied_benchmarks:
            constructs = (
                f" Virtual constructs: {', '.join(item.virtual_constructs)}."
                if item.virtual_constructs
                else ""
            )
            lines.append(
                f"{item.name} ({item.category}) applies to {', '.join(item.applies_to) or 'all targets'}. "
                f"{item.description}{constructs}"
            )
        return "\n".join(lines)

    def _severity_answer(self, result: ReviewResult, question: str) -> str:
        severity = next(
            (item for item in ("critical", "high", "medium", "low", "info") if item in question),
            None,
        )
        findings = [
            finding
            for finding in result.findings
            if severity is None or finding.severity.value == severity
        ]
        if not findings:
            return f"No {severity or 'matching'} findings were generated."
        return self._finding_list(findings)

    def _management_answer(self, result: ReviewResult, question: str) -> str:
        matching = [
            finding
            for finding in result.findings
            if any(term in f"{finding.title} {finding.description}".lower() for term in question.split())
        ]
        if not matching:
            services = ", ".join(result.inventory.management_services) or "none detected"
            return f"Detected management services: {services}."
        return self._finding_list(matching)

    def _compliance_answer(self, result: ReviewResult, question: str) -> str:
        controls = result.compliance_summary.controls
        selected = [
            control
            for control in controls
            if any(token in f"{control.framework} {control.control}".lower() for token in question.split())
        ]
        if not selected:
            selected = controls
        if not selected:
            return "No compliance mappings were generated for this review."
        lines = [
            (
                f"{item.framework} {item.control}: {item.finding_count} finding(s), "
                f"highest severity {item.highest_severity.value}. {item.description}"
            )
            for item in selected[:8]
        ]
        return "\n".join(lines)

    def _remediation_answer(self, result: ReviewResult) -> str:
        if not result.findings:
            return "No remediation is required from deterministic findings."
        prioritised = ReviewQuery(result).priority("what should i fix first")
        if prioritised:
            return prioritised
        lines = [
            f"{index}. {finding.title}: {finding.recommendation}"
            for index, finding in enumerate(result.findings[:8], start=1)
        ]
        return "\n".join(lines)

    def _inventory_answer(self, result: ReviewResult) -> str:
        inventory = result.inventory
        return (
            f"Hostname: {inventory.system_settings.hostname or 'unknown'}\n"
            f"Interfaces: {len(inventory.interfaces)}\n"
            f"Zones: {len(inventory.zones)} ({', '.join(inventory.zones) or 'none'})\n"
            f"Security policies: {len(inventory.security_policies)}\n"
            f"NAT policies: {len(inventory.nat_policies)}\n"
            f"VPN entries: {len(inventory.vpn_configuration)}\n"
            f"Routes: {len(inventory.routes)}\n"
            f"Management services: {', '.join(inventory.management_services) or 'none detected'}"
        )

    def _relationship_answer(self, result: ReviewResult) -> str:
        policies = result.relationship_summary.policies
        if not policies:
            return "No policy relationships were extracted."
        lines = []
        for policy in policies[:6]:
            link_count = sum(
                len(group)
                for group in (
                    policy.source_zones,
                    policy.destination_zones,
                    policy.source_interfaces,
                    policy.destination_interfaces,
                    policy.source_objects,
                    policy.destination_objects,
                    policy.services,
                    policy.nat_policies,
                    policy.vpn,
                    policy.routes,
                )
            )
            lines.append(f"{policy.policy_name}: {link_count} relationship link(s).")
        return "\n".join(lines)

    def _checklist_answer(self, result: ReviewResult) -> str:
        if not result.custom_checks:
            return "No custom checklist was supplied for this review."
        passed = len([item for item in result.custom_checks if item.passed])
        failed = len(result.custom_checks) - passed
        failed_items = [item.expected for item in result.custom_checks if not item.passed]
        detail = f" Failed checks: {', '.join(failed_items)}." if failed_items else ""
        return f"Custom checklist results: {passed} passed, {failed} failed.{detail}"

    def _finding_list(self, findings) -> str:
        return "\n".join(
            f"{index}. {finding.severity.value.upper()} - {finding.title}: {finding.description}"
            for index, finding in enumerate(findings[:8], start=1)
        )

    def _highest_severity(self, result: ReviewResult) -> str:
        order = ["critical", "high", "medium", "low", "info"]
        for severity in order:
            if any(finding.severity.value == severity for finding in result.findings):
                return severity
        return "none"
