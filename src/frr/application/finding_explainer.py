"""A plain-language explanation for every finding, written from proven facts only.

A finding page showed the right proof -- the rule line, the group's member
line, the service's port line -- but left the reader to join them up. On a real
FortiGate the clear-text finding for "Allow_AutoClient-T&T_To_Swift" quoted
``set tcp-portrange 49171 80`` without saying that a space separates two ports,
that the object's *name* reads as the range 49171-49180 (so port 80 was most
likely opened by mistake), or that two other policies use the same group and
are fixed by the same one-line change. An assessor had to work that out and
write it by hand for every finding.

This module writes that explanation deterministically. Every sentence is built
from something the review already proved: the parsed rule, the expanded
addresses and ports, the proof chain's lines, the object definitions and the
manual-validation reason. Nothing is inferred that the configuration does not
state; where a point is an inference (the intended port range), it is worded
as one and asks for confirmation.

``generated_by`` is ``"rules"``. An AI rewrite may replace the wording later,
but this version is always produced first and remains the fallback, so the
tool explains every finding clearly with no model available.
"""

from __future__ import annotations

import re

from frr.application.object_proof import _PORT_NAMES
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import (
    Evidence,
    ExplainedFinding,
    FindingExplanation,
    ManualValidationTask,
    ProofStep,
)

#: How many addresses or ports a sentence names before it says "and N more".
_LIST_LIMIT = 6
#: Other policies named individually in the shared-object note.
_SHARED_LIMIT = 8

_RULE_REF = re.compile(r'Rule "(?P<name>[^"]*)"(?: #(?P<seq>\d+))?(?: \(ID (?P<id>[^)]+)\))?')
_GROUP_STEP = re.compile(r"^group (?P<group>.+?) includes (?P<member>.+)$")
_OPENS_STEP = re.compile(r"^(?P<name>.+) opens (?P<value>\S+)$")
_FORTI_PORTS = re.compile(r"^set\s+(tcp|udp|sctp)-portrange\s+(.+)$", re.IGNORECASE)
_NAME_RANGE = re.compile(r"(?<!\d)(\d{2,5})-(\d{1,5})(?!\d)")
_NAME_PORT = re.compile(r"(?:^|[_\s-])(\d{2,5})$")
_INSPECTION = re.compile(
    r"set\s+(?:utm-status\s+enable|ips-sensor|av-profile|webfilter-profile|application-list)\b"
    r"|<profile-setting>|\binspect\b",
    re.IGNORECASE,
)


class FindingExplainer:
    """Attach a :class:`FindingExplanation` to each finding."""

    def attach(
        self,
        findings: list[ExplainedFinding],
        contexts: list[CommonFirewallModel],
        expanded_contexts: list[CommonFirewallModel],
        manual_tasks: list[ManualValidationTask] | None = None,
    ) -> None:
        self._policies = {policy.id: policy for context in contexts for policy in context.security_policies}
        self._owners = {policy.id: context for context in contexts for policy in context.security_policies}
        self._expanded = {
            policy.id: policy for context in expanded_contexts for policy in context.security_policies
        }
        self._manual = {task.finding_id: task for task in manual_tasks or []}
        self._users: dict[int, dict[str, list[SecurityPolicy]]] = {}
        for finding in findings:
            try:
                finding.explanation = self.explain(finding)
            except Exception:  # an explanation must never cost the finding
                finding.explanation = None

    def attach_flow(self, summary) -> None:
        """Explain each failed network-flow test case by its first matched rule."""
        for item in getattr(summary, "results", []) or []:
            if item.status != "fail" or not item.matches:
                continue
            match = item.matches[0]
            policy = self._policies.get(match.policy_id)
            if policy is None:
                continue
            evidence = Evidence(
                location=match.policy_id,
                detail=match.detail,
                raw_line_number=match.raw_line_number,
                raw_snippet=match.raw_snippet,
                rule_start_line=match.rule_start_line,
                rule_end_line=match.rule_end_line,
            )
            stand_in = ExplainedFinding(
                id=item.id,
                title=item.title,
                severity=item.severity,
                description=item.statement or item.question,
                evidence=[evidence],
                recommendation=item.remediation,
                executive_summary="",
            )
            try:
                explanation = self._policy(stand_in, evidence, policy)
            except Exception:
                continue
            others = len(item.matches) - 1 + item.truncated_matches
            if others > 0:
                explanation.notes.append(
                    f"This test matched {others} more rule{'s' if others != 1 else ''}; "
                    "each is listed in the network-flow section of the report."
                )
            item.explanation = explanation

    # -- one finding -----------------------------------------------------------

    def explain(self, finding: ExplainedFinding) -> FindingExplanation:
        evidence = finding.evidence[0] if finding.evidence else None
        policy = self._policies.get(evidence.location) if evidence else None
        if finding.rule_relation is not None:
            return self._relation(finding)
        if policy is not None and evidence is not None:
            return self._policy(finding, evidence, policy)
        if evidence is not None and evidence.location == "software_version":
            return self._version(finding, evidence)
        if finding.assessment_status == "manual_validation" and not (evidence and evidence.raw_line_number):
            return self._manual_only(finding, evidence)
        return self._setting(finding, evidence)

    # -- a rule ----------------------------------------------------------------

    def _policy(self, finding: ExplainedFinding, evidence: Evidence, policy: SecurityPolicy) -> FindingExplanation:
        expanded = self._expanded.get(policy.id, policy)
        label = _policy_label(policy, evidence)
        zones = ""
        if policy.source_zones or policy.destination_zones:
            zones = f" ({', '.join(policy.source_zones) or 'any'} to {', '.join(policy.destination_zones) or 'any'})"
        verb = {"allow": "allows", "deny": "blocks", "drop": "blocks", "reject": "rejects"}.get(
            (policy.action or "").lower(), f"applies '{policy.action}' to"
        )
        sources = _named_list([_host(value) for value in expanded.sources], "any source")
        destinations = _named_list([_host(value) for value in expanded.destinations], "any destination")
        services = _named_list([_service(value) for value in expanded.services], "any service")
        summary = f"{label}{zones} {verb} {sources} to reach {destinations} on {services}."
        issue = _issue_statement(evidence, finding)
        if issue:
            summary += f" {issue}"
        if policy.disabled:
            summary += " The policy is disabled in this configuration."

        chain = []
        if evidence.raw_line_number and evidence.raw_snippet:
            if re.match(r"^(set name|edit|name|<entry)\b", evidence.raw_snippet.strip(), re.IGNORECASE):
                where = (
                    f"Lines {evidence.rule_start_line}-{evidence.rule_end_line}"
                    if evidence.rule_start_line and evidence.rule_end_line
                    else f"Line {evidence.raw_line_number}"
                )
                chain.append(f"{where}: the policy definition (`{evidence.raw_snippet}`).")
            else:
                chain.append(f"Line {evidence.raw_line_number}: the policy states `{evidence.raw_snippet}`.")
        chain += [_chain_sentence(step) for step in evidence.proof_chain]

        notes: list[str] = []
        leaf = _leaf_object(evidence.proof_chain)
        notes += _port_syntax_notes(evidence.proof_chain)
        if leaf:
            notes += _name_mismatch_notes(leaf, evidence.proof_chain)
        if _is_clear_text(finding) and _INSPECTION.search(policy.raw or ""):
            notes.append(
                "Security inspection (IPS/antivirus) is applied to this policy. Inspection examines the "
                "traffic but does not encrypt it, so the data still crosses the network in clear text."
            )
        shared = self._shared_users(policy, evidence.proof_chain)
        if shared:
            names = ", ".join(_short_label(item) for item in shared[:_SHARED_LIMIT])
            more = f" and {len(shared) - _SHARED_LIMIT} more" if len(shared) > _SHARED_LIMIT else ""
            notes.append(
                f"The same object is used by {len(shared)} other "
                f"{'policy' if len(shared) == 1 else 'policies'}: {names}{more}. "
                "Correcting the object fixes all of them; changing only this policy does not."
            )
        notes += self._manual_note(finding)

        if leaf:
            last = evidence.proof_chain[-1]
            also = f" This one change also applies to the {len(shared)} other policies listed above." if shared else ""
            fix_at = f'Line {last.line_number}, object "{leaf}": `{last.snippet}`.{also}'
        elif evidence.rule_start_line:
            fix_at = f"{label}, lines {evidence.rule_start_line}-{evidence.rule_end_line or evidence.rule_start_line}."
        else:
            fix_at = f"{label}."
        return FindingExplanation(summary=summary, chain=chain, notes=notes, fix_at=fix_at)

    def _shared_users(self, policy: SecurityPolicy, chain: list[ProofStep]) -> list[SecurityPolicy]:
        """Other enabled policies that reach the chain's objects, directly or through a group."""
        objects = _chain_objects(chain)
        if not objects:
            return []
        context = self._owners.get(policy.id)
        if context is None:
            return []
        users = self._object_users(context)
        found: dict[str, SecurityPolicy] = {}
        for name in objects:
            for other in users.get(name.lower(), []):
                if other.id != policy.id and not other.disabled:
                    found[other.id] = other
        return sorted(found.values(), key=lambda item: (item.sequence or 0, item.name))

    def _object_users(self, context: CommonFirewallModel) -> dict[str, list[SecurityPolicy]]:
        """Object name -> policies that use it, following group membership."""
        key = id(context)
        if key in self._users:
            return self._users[key]
        parents: dict[str, set[str]] = {}
        for group in context.object_groups:
            for member in group.members:
                parents.setdefault(member.lower(), set()).add(group.name.lower())
        direct: dict[str, list[SecurityPolicy]] = {}
        for policy in context.security_policies:
            for name in {*policy.services, *policy.sources, *policy.destinations}:
                direct.setdefault(name.lower(), []).append(policy)
        users: dict[str, list[SecurityPolicy]] = {}
        names = set(direct) | set(parents)
        for name in names:
            seen: set[str] = set()
            stack = [name]
            collected: dict[str, SecurityPolicy] = {}
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                for policy in direct.get(current, []):
                    collected[policy.id] = policy
                stack.extend(parents.get(current, ()))
            users[name] = list(collected.values())
        self._users[key] = users
        return users

    # -- a pair of rules -------------------------------------------------------

    def _relation(self, finding: ExplainedFinding) -> FindingExplanation:
        relation = finding.rule_relation
        earlier, later = relation.earlier, relation.later
        summary = relation.summary or (
            f'Rule "{later.name}" comes after rule "{earlier.name}", and the earlier rule already matches '
            "the traffic it is meant to handle."
        )
        chain = []
        for side, word in ((earlier, "earlier"), (later, "later")):
            if side.start_line:
                chain.append(f'Lines {side.start_line}-{side.end_line or side.start_line}: the {word} rule "{side.name}".')
        notes = [relation.verdict] if relation.verdict else []
        if relation.also_covered_by:
            notes.append("Also covered by: " + ", ".join(relation.also_covered_by) + ".")
        notes += [f"{item.field}: {item.summary}" for item in relation.fields if getattr(item, "summary", None)][:4]
        fix_at = finding.recommendation_override or finding.rule_advice or relation.verdict or None
        notes = [note for note in notes if note != fix_at]
        return FindingExplanation(summary=summary, chain=chain, notes=notes, fix_at=fix_at)

    # -- firmware --------------------------------------------------------------

    def _version(self, finding: ExplainedFinding, evidence: Evidence) -> FindingExplanation:
        chain = []
        if evidence.raw_line_number and evidence.raw_snippet:
            chain.append(f"Line {evidence.raw_line_number}: the device states `{evidence.raw_snippet}`.")
        cve = re.search(r"CVE-\d{4}-\d+", finding.title)
        if cve:
            summary = (
                f"The device runs {evidence.detail}, which is inside the version range affected by {cve.group(0)}."
            )
        else:
            summary = evidence.detail if evidence.detail.endswith(".") else f"{evidence.detail}."
        notes = []
        if "not exposed as configured" in finding.description:
            notes.append(
                "The vulnerable feature is not enabled in this configuration, so the device is not exploitable "
                "as configured. Upgrade on the normal patch schedule, and before the feature is enabled."
            )
        if cve and finding.requires_manual_validation:
            notes.append("The exact build is not stated in the export; confirm it on the device before treating this as confirmed.")
        if cve:
            fix_at = finding.recommendation
        else:
            command = re.search(r"Run `([^`]+)`", evidence.detail or "")
            fix_at = (
                f"Run `{command.group(1)}` on the device, record the version, and check it against the vendor advisories."
                if command
                else "Confirm the running version on the device and check it against the vendor advisories."
            )
            notes = [note for note in notes if not note.startswith("Needs confirmation")]
        return FindingExplanation(summary=summary, chain=chain, notes=notes, fix_at=fix_at)

    # -- a device setting ------------------------------------------------------

    def _setting(self, finding: ExplainedFinding, evidence: Evidence | None) -> FindingExplanation:
        detail = (evidence.detail if evidence else "").strip()
        summary = detail if detail and detail != finding.description.strip() else _first_sentence(finding.description)
        subject = _subject(finding)
        if subject and subject.lower() not in summary.lower():
            summary = f"{subject}: {summary[:1].lower()}{summary[1:]}"
        summary = summary[:1].upper() + summary[1:]
        if summary and not summary.endswith((".", "?", "!")):
            summary += "."
        chain = []
        for item in finding.evidence[:3]:
            if item.raw_line_number and item.raw_snippet:
                chain.append(f"Line {item.raw_line_number}: `{item.raw_snippet}`.")
        if len(finding.evidence) > 3:
            chain.append(f"... and {len(finding.evidence) - 3} more places in the configuration.")
        notes = self._manual_note(finding)
        if finding.evidence_basis == "platform_default":
            notes.append(
                "This is the platform's default behaviour: the setting is not written in the export, so the "
                "conclusion comes from the vendor default and should be confirmed on the device."
            )
        fix_at = chain[0] if chain else finding.recommendation
        return FindingExplanation(summary=summary, chain=chain, notes=notes, fix_at=fix_at)

    def _manual_only(self, finding: ExplainedFinding, evidence: Evidence | None) -> FindingExplanation:
        task = self._manual.get(finding.id)
        detail = (evidence.detail if evidence else "").strip()
        summary = (
            "This cannot be confirmed from the configuration file"
            + (f": {detail[0].lower() + detail[1:]}" if detail else ".")
        )
        if not summary.endswith((".", "?", "!")):
            summary += "."
        notes = []
        if task and task.why_manual:
            notes.append(f"Why the file cannot settle it: {task.why_manual}")
        commands = _vendor_commands(task.commands if task else [], self._vendor_words(finding))
        if commands:
            notes.append("Check on the device with: " + "; ".join(commands[:3]) + ".")
        if task and task.evidence_required:
            notes.append("Evidence to collect: " + "; ".join(task.evidence_required[:3]) + ".")
        return FindingExplanation(
            summary=summary,
            chain=[],
            notes=notes,
            fix_at="Confirm with the client or on the device, then record the result as the evidence for this item.",
        )

    def _vendor_words(self, finding: ExplainedFinding) -> set[str]:
        context = next(
            (
                item
                for item in self._owners.values()
                if item.device_name == finding.device_name and item.context_name == finding.context_name
            ),
            next(iter(self._owners.values()), None),
        )
        if context is None:
            return set()
        words = {str(getattr(context.vendor, "value", context.vendor)).replace("_", " ").lower()}
        for text in (context.os_name, context.device_type):
            if text:
                words.add(text.lower())
        return words

    def _manual_note(self, finding: ExplainedFinding) -> list[str]:
        if finding.assessment_status != "manual_validation":
            return []
        task = self._manual.get(finding.id)
        if task and task.why_manual:
            return [f"Needs confirmation: {task.why_manual}"]
        return ["Needs confirmation: the configuration file alone cannot settle this."]


# -- wording helpers -----------------------------------------------------------


def _policy_label(policy: SecurityPolicy, evidence: Evidence) -> str:
    match = _RULE_REF.search(evidence.detail or "")
    native = match.group("id") if match and match.group("id") else policy.id.rsplit("-", 1)[-1]
    return f'Policy "{policy.name}" (ID {native})' if policy.name else f"Policy {native}"


def _short_label(policy: SecurityPolicy) -> str:
    native = policy.id.rsplit("-", 1)[-1]
    return f'"{policy.name}" (ID {native})' if policy.name else f"ID {native}"


def _host(value: str) -> str:
    return value[:-3] if value.endswith("/32") else value


def _service(value: str) -> str:
    match = re.match(r"^(tcp|udp|sctp)/(\d+)$", value, re.IGNORECASE)
    if match:
        names = sorted(_PORT_NAMES.get(int(match.group(2)), ()))
        if names:
            return f"{value} ({names[0].upper()})"
    return value


def _named_list(values: list[str], empty: str) -> str:
    values = list(dict.fromkeys(value for value in values if value))
    if not values or any(value.lower() in {"any", "all", "0.0.0.0/0", "any-ipv4", "::/0"} for value in values):
        return empty
    if len(values) <= _LIST_LIMIT:
        return values[0] if len(values) == 1 else ", ".join(values[:-1]) + " and " + values[-1]
    return ", ".join(values[:_LIST_LIMIT]) + f" and {len(values) - _LIST_LIMIT} more"


def _issue_statement(evidence: Evidence, finding: ExplainedFinding) -> str:
    """The check's own words for the problem, e.g. "Opens the standard port of clear-text services: http (tcp/80)."."""
    detail = evidence.detail or ""
    head = detail.split(' Rule "', 1)[0].strip() if ' Rule "' in detail else detail.strip()
    if head:
        sentence = head if head.endswith(".") else f"{head}."
        return f"The problem: {sentence[0].lower()}{sentence[1:]}"
    if evidence.matched_values:
        return "The problem is " + ", ".join(_service(value) for value in evidence.matched_values[:4]) + "."
    return ""


def _chain_sentence(step: ProofStep) -> str:
    where = f"Line {step.line_number}" if step.line_number else "Built into the firmware"
    group = _GROUP_STEP.match(step.note)
    if group:
        return f'{where}: group "{group.group("group")}" contains "{group.group("member")}" (`{step.snippet}`).'
    opened = _OPENS_STEP.match(step.note)
    if opened:
        return f'{where}: "{opened.group("name")}" opens {_service(opened.group("value"))} (`{step.snippet}`).'
    return f"{where}: {step.note} (`{step.snippet}`)."


def _chain_objects(chain: list[ProofStep]) -> list[str]:
    names: list[str] = []
    for step in chain:
        group = _GROUP_STEP.match(step.note)
        if group:
            names += [group.group("group"), group.group("member")]
            continue
        opened = _OPENS_STEP.match(step.note)
        if opened:
            names.append(opened.group("name"))
    return list(dict.fromkeys(names))


def _leaf_object(chain: list[ProofStep]) -> str | None:
    for step in reversed(chain):
        opened = _OPENS_STEP.match(step.note)
        if opened and step.line_number:
            return opened.group("name")
    return None


def _port_syntax_notes(chain: list[ProofStep]) -> list[str]:
    notes = []
    for step in chain:
        match = _FORTI_PORTS.match(step.snippet.strip())
        if not match:
            continue
        tokens = match.group(2).split()
        if len(tokens) < 2:
            continue
        listed = " and ".join(f"port {token}" for token in tokens) if len(tokens) <= 4 else ", ".join(tokens)
        notes.append(
            f"In FortiOS a space separates individual ports, so `{step.snippet.strip()}` opens {listed}, "
            "not a range. A range is written with a dash (for example 49171-49180)."
        )
    return notes


def _configured_ports(snippet: str) -> list[tuple[int, int]]:
    spans = []
    for low, high in re.findall(r"(?<![\w.:])(\d{1,5})(?:-(\d{1,5}))?(?::[\d-]+)?(?![\w.])", snippet):
        spans.append((int(low), int(high or low)))
    return spans


def _name_mismatch_notes(name: str, chain: list[ProofStep]) -> list[str]:
    """The object's name states ports the object does not open -- a likely typo, worded as one."""
    last = next((step for step in reversed(chain) if _OPENS_STEP.match(step.note) and step.line_number), None)
    if last is None:
        return []
    configured = _configured_ports(last.snippet)
    if not configured:
        return []
    shown = _and_list([str(low) if low == high else f"{low}-{high}" for low, high in configured])
    ranged = _NAME_RANGE.search(name)
    if ranged:
        low_text, high_text = ranged.groups()
        low = int(low_text)
        high = int(high_text) if len(high_text) >= len(low_text) else int(low_text[: len(low_text) - len(high_text)] + high_text)
        if high > low and (low, high) not in configured:
            outside = [f"{a}" if a == b else f"{a}-{b}" for a, b in configured if b < low or a > high]
            missing = _uncovered(low, high, configured)
            parts = [
                f'The object name "{name}" reads like the range {low}-{high}, but the configuration opens {shown}.'
            ]
            if outside:
                parts.append(
                    f"If the range was intended, {', '.join('port ' + item for item in outside)} "
                    f"{'was' if len(outside) == 1 else 'were'} opened by mistake"
                    + (f", and {_ports_phrase(missing)} of the intended range {'is' if len(missing) == 1 and missing[0][0] == missing[0][1] else 'are'} not open." if missing else ".")
                )
            parts.append("Confirm the intended ports with the application owner.")
            return [" ".join(parts)]
        return []
    single = _NAME_PORT.search(name)
    if single:
        port = int(single.group(1))
        if not any(a <= port <= b for a, b in configured):
            return [
                f'The object name "{name}" suggests port {port}, but the configuration opens {shown}. '
                "Confirm which is intended."
            ]
    return []


def _is_clear_text(finding: ExplainedFinding) -> bool:
    text = f"{finding.title} {finding.description}".lower()
    return "clear-text" in text or "cleartext" in text


def _first_sentence(text: str) -> str:
    text = (text or "").strip()
    match = re.match(r"(.+?[.!?])(\s|$)", text)
    return match.group(1) if match else text


def _and_list(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _uncovered(low: int, high: int, configured: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The spans of ``low..high`` no configured port covers."""
    gaps: list[tuple[int, int]] = []
    start = None
    for port in range(low, high + 1):
        covered = any(a <= port <= b for a, b in configured)
        if not covered and start is None:
            start = port
        if covered and start is not None:
            gaps.append((start, port - 1))
            start = None
    if start is not None:
        gaps.append((start, high))
    return gaps


def _ports_phrase(spans: list[tuple[int, int]]) -> str:
    parts = [str(a) if a == b else f"{a}-{b}" for a, b in spans]
    single = len(spans) == 1 and spans[0][0] == spans[0][1]
    return ("port " if single else "ports ") + _and_list(parts)


#: How the vendor label at the start of a manual-validation command matches the device.
_COMMAND_VENDOR = {
    "fortios": ("fortinet", "fortigate", "fortios"),
    "cisco asa": ("cisco asa", "asa", "firepower", "threat defense"),
    "cisco ios": ("cisco ios", "nx-os", "nexus", "ios"),
    "pan-os": ("palo alto", "pan-os", "panos"),
    "junos": ("juniper", "junos", "srx"),
    "check point": ("check point", "checkpoint", "gaia"),
    "sonicos": ("sonicwall", "sonicos"),
    "sophos": ("sophos", "sfos"),
}


def _vendor_commands(commands: list[str], words: set[str]) -> list[str]:
    """Only the commands for this device's platform; all of them when none is labelled for it."""
    text = " ".join(words)
    picked = []
    for command in commands:
        label = command.split(":", 1)[0].strip().lower()
        aliases = _COMMAND_VENDOR.get(label, (label,))
        if any(re.search(rf"(?<![a-z]){re.escape(alias)}(?![a-z])", text) for alias in aliases):
            picked.append(command)
    return picked or commands


def _subject(finding: ExplainedFinding) -> str:
    """What the finding is about when its evidence does not say: an interface, a zone, a title's object."""
    if finding.interface_name:
        return f"Interface {finding.interface_name}"
    evidence = finding.evidence[0] if finding.evidence else None
    match = re.match(r"^interfaces\.(.+?)\.[a-z_]+$", evidence.location if evidence else "")
    if match:
        return f"Interface {match.group(1)}"
    if ":" in finding.title:
        return finding.title.split(":", 1)[1].strip()
    return ""
