"""Questions a reviewer asks, answered from the review model itself.

The assistant used to match a question to a topic by keyword and print that
topic's list: "which rules allow any to any?" listed the first rules in the
file, "is SSH open from WAN?" and "explain rule DMZ-WAN-ANY" both returned the
generic summary. This module answers those questions by querying the parsed
rules, the findings and their priorities, so the answer is right with or
without a language model -- and when a model is configured it is handed these
facts to explain, never asked to find them itself.

Every answer is Markdown. A finding is cited as a link to ``#finding=<id>``,
which the interface opens in the finding panel.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass
from urllib.parse import quote

from frr.application.rule_positions import inactive_policy_ids, policy_ref
from frr.application.flow_semantics import display_value, service_shape
from frr.application.object_expansion import ObjectExpansionEngine
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import ExplainedFinding, ReviewResult

_CONTROL_ID = re.compile(r"\b[A-Z][A-Z0-9]*-[A-Z0-9]+-\d+")
_BAND_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
_ANY = {"any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0", ""}
_LIST_LIMIT = 15

#: Services a question can name: the words that name them and their ports.
SERVICES: dict[str, tuple[tuple[str, ...], tuple[int, ...]]] = {
    "SSH": (("ssh",), (22,)),
    "Telnet": (("telnet",), (23,)),
    "RDP": (("rdp", "remote desktop", "ms-rdp", "mstsc", "terminal services"), (3389,)),
    "HTTPS": (("https",), (443, 8443)),
    "HTTP": (("http",), (80, 8080)),
    "SMB": (("smb", "cifs", "netbios", "microsoft-ds", "file sharing"), (445, 139)),
    "FTP": (("ftp",), (21,)),
    "SNMP": (("snmp",), (161, 162)),
    "DNS": (("dns",), (53,)),
    "NTP": (("ntp",), (123,)),
    "LDAP": (("ldap",), (389, 636)),
    "SMTP": (("smtp", "email", "mail"), (25, 465, 587)),
    "database": (("database", "sql", "mssql", "mysql", "oracle", "postgres"), (1433, 3306, 1521, 5432)),
    "VNC": (("vnc",), (5900,)),
    "ICMP": (("icmp", "ping"), ()),
}

_ACCESS_VERBS = re.compile(
    r"\b(open|opened|allow(ed|s)?|permit(ted|s)?|expos(ed|es)|reachable|accessible|"
    r"exposure|reach|access|enabled for|can .* (reach|connect|use))\b"
)
_UNTRUSTED_WORDS = {"internet", "wan", "outside", "external", "untrust", "untrusted", "public"}
_DEICTIC = re.compile(r"\b(this|that|it|its|above|current|selected|open)\b")


def finding_link(finding: ExplainedFinding, label: str | None = None) -> str:
    text = (label or finding.title).replace("[", "(").replace("]", ")")
    return f"[{text}](#finding={quote(finding.id, safe='')})"


def control_of(finding: ExplainedFinding) -> str:
    match = _CONTROL_ID.search(finding.id)
    return match.group(0) if match else finding.id


def subject_of(finding: ExplainedFinding) -> str:
    match = _CONTROL_ID.search(finding.id)
    return finding.id[match.end():].lstrip(":") if match else ""


def control_title(finding: ExplainedFinding) -> str:
    return finding.title.split(":")[0].strip()


def instance_label(finding: ExplainedFinding) -> str:
    parts = finding.title.split(":", 1)
    return parts[1].strip() if len(parts) == 2 else finding.title


@dataclass
class _Rule:
    context: CommonFirewallModel
    policy: SecurityPolicy
    expanded: SecurityPolicy


class ReviewQuery:
    #: Expanded models are costly on large rulebases; keep a few in memory.
    _expanded_cache: "OrderedDict[str, list]" = OrderedDict()

    def __init__(self, result: ReviewResult) -> None:
        self.result = result
        self.contexts = result.inventory_contexts or [result.inventory]
        self.multi = len([c for c in self.contexts if c.security_policies]) > 1
        self._rules: list[_Rule] | None = None
        self._by_policy: dict[tuple[str, str], list[ExplainedFinding]] | None = None

    # ----- shared lookups ---------------------------------------------------

    def rules(self) -> list[_Rule]:
        if self._rules is None:
            key = self.result.inventory.raw_config_hash + str(len(self.contexts))
            cached = self._expanded_cache.get(key)
            if cached is None:
                engine = ObjectExpansionEngine()
                cached = []
                for context in self.contexts:
                    if not context.security_policies:
                        continue
                    try:
                        expanded = engine.expanded_model(context)
                        expanded_by_id = {p.id: p for p in expanded.security_policies}
                    except Exception:  # expansion is a refinement, never a requirement
                        expanded_by_id = {}
                    for policy in context.security_policies:
                        cached.append(_Rule(context, policy, expanded_by_id.get(policy.id, policy)))
                self._expanded_cache[key] = cached
                while len(self._expanded_cache) > 4:
                    self._expanded_cache.popitem(last=False)
            self._rules = cached
        return self._rules

    def findings_by_policy(self) -> dict[tuple[str, str], list[ExplainedFinding]]:
        if self._by_policy is None:
            grouped: dict[tuple[str, str], list[ExplainedFinding]] = {}
            for finding in self.result.findings:
                subject = subject_of(finding)
                if not subject:
                    continue
                context = (finding.context_name or "").lower()
                for key in {subject, subject.split(":", 1)[0]}:
                    grouped.setdefault((context, key), []).append(finding)
            self._by_policy = grouped
        return self._by_policy

    def findings_for(self, rule: _Rule) -> list[ExplainedFinding]:
        context = (rule.context.context_name or "").lower()
        found = self.findings_by_policy().get((context, rule.policy.id), [])
        if not found:
            # Findings from a single-context review may not carry the context.
            found = self.findings_by_policy().get(("", rule.policy.id), [])
        return sorted(found, key=self._risk_key)

    @staticmethod
    def _risk_key(finding: ExplainedFinding) -> tuple:
        risk = finding.risk
        return (_BAND_RANK.get(risk.band, 9) if risk else 9, -(risk.score if risk else 0))

    def actionable(self) -> list[ExplainedFinding]:
        return sorted(
            (f for f in self.result.findings if f.assessment_status != "informational"),
            key=self._risk_key,
        )

    def _rule_line(self, rule: _Rule, extra: str = "") -> str:
        policy = rule.policy
        zones = f"{', '.join(policy.source_zones) or 'any'} → {', '.join(policy.destination_zones) or 'any'}"
        where = f" [{rule.context.context_name}]" if self.multi and rule.context.context_name else ""
        findings = self.findings_for(rule)
        cited = ""
        if findings:
            top = findings[0]
            band = f"{top.risk.band} " if top.risk else ""
            cited = f" — top finding: {band}{finding_link(top, control_title(top))}"
            if len(findings) > 1:
                cited += f" +{len(findings) - 1} more"
        return f"- **{policy.name}**{where} ({zones}){extra}{cited}"

    def _zone_type(self, context: CommonFirewallModel, zone: str) -> str:
        for item in context.zone_details:
            if item.name.lower() == zone.lower():
                return (item.zone_type or "").upper()
        return ""

    def _zone_is_untrusted(self, context: CommonFirewallModel, zone: str) -> bool:
        zone_type = self._zone_type(context, zone)
        if zone_type:
            return zone_type in {"WAN", "DMZ", "VPN", "WIFI"}
        return any(word in zone.lower() for word in ("wan", "outside", "internet", "untrust", "external"))

    def _zone_is_internet(self, context: CommonFirewallModel, zone: str) -> bool:
        zone_type = self._zone_type(context, zone)
        if zone_type:
            return zone_type == "WAN"
        return any(word in zone.lower() for word in ("wan", "outside", "internet", "untrust", "external"))

    # ----- intents ----------------------------------------------------------

    def focused(self, question: str, finding_id: str | None) -> str | None:
        """The finding open in the panel, when the question points at it."""
        if not finding_id:
            return None
        finding = next((f for f in self.result.findings if f.id == finding_id), None)
        if finding is None:
            return None
        if self.mentioned_rule(question) is not None:
            return None
        if not (_DEICTIC.search(question) or re.search(r"\b(explain|why|fix|remediate|how)\b", question)):
            return None
        return self.explain_finding(finding, question)

    def explain_finding(self, finding: ExplainedFinding, question: str = "") -> str:
        lines = [f"### {finding.title}"]
        chips = [finding.severity.value.upper()]
        if finding.risk:
            chips.insert(0, f"{finding.risk.band} (score {max(0, finding.risk.score)})")
            if finding.risk.exposure not in {"undetermined", "internal"}:
                chips.append(f"{finding.risk.exposure}-facing")
        chips.append(finding.assessment_status.replace("_", " "))
        lines.append(" · ".join(chips))
        wants_fix = bool(re.search(r"\b(fix|remediat|resolve|what (should|do) i do|how)\b", question))
        plan = finding.remediation
        advice = plan.action if plan else (getattr(finding, "rule_advice", None) or finding.recommendation)
        if wants_fix:
            lines.append(f"**What to do:** {advice}")
            if plan:
                if plan.business_risk:
                    lines.append(f"**Why it matters:** {plan.business_risk}")
                lines.append("**Steps:**\n" + "\n".join(f"{i}. {step}" for i, step in enumerate(plan.steps, 1)))
                if plan.where:
                    lines.append(f"**Where{f' on {plan.vendor}' if plan.vendor else ''}:** `{plan.where}`")
                if plan.verify:
                    lines.append(f"**Verify:** {plan.verify}")
                if plan.caution:
                    lines.append(f"**Watch out for:** {plan.caution}")
                lines.append(finding_link(finding, "Open this finding"))
                return "\n\n".join(lines)
        lines.append(f"**What was found:** {finding.description}")
        if finding.evidence:
            evidence = finding.evidence[0]
            lines.append(f"**Evidence:** `{evidence.location}` — {evidence.detail}")
        if finding.risk and finding.risk.rationale:
            lines.append("**Why this priority:**\n" + "\n".join(f"- {item}" for item in finding.risk.rationale[:4]))
        lines.append(f"**Impact:** {finding.impact}")
        if not wants_fix:
            lines.append(f"**What to do:** {advice}")
            if plan and plan.business_risk:
                lines.append(f"**Why it matters:** {plan.business_risk}")
        if finding.compliance:
            mapped = ", ".join(f"{item.framework} {item.control}" for item in finding.compliance[:5])
            lines.append(f"**Compliance:** {mapped}")
        lines.append(finding_link(finding, "Open this finding"))
        return "\n\n".join(lines)

    def mentioned_rule(self, question: str) -> _Rule | None:
        lowered = question.lower()
        best: _Rule | None = None
        for rule in self.rules():
            name = rule.policy.name.strip()
            if len(name) < 3 or name.lower() in _ANY:
                continue
            pattern = rf"(?<![\w-]){re.escape(name.lower())}(?![\w-])"
            if re.search(pattern, lowered) and (best is None or len(name) > len(best.policy.name)):
                best = rule
        return best

    def mentioned_rulebase(self, question: str) -> list[_Rule]:
        """The rules of a rulebase or access list the question names."""
        lowered = question.lower()
        names = {r.policy.rulebase_name for r in self.rules() if r.policy.rulebase_name and len(r.policy.rulebase_name) >= 3}
        hit = max(
            (n for n in names if re.search(rf"(?<![\w-]){re.escape(n.lower())}(?![\w-])", lowered)),
            key=len, default=None,
        )
        return [r for r in self.rules() if r.policy.rulebase_name == hit] if hit else []

    def explain_rulebase(self, rules: list[_Rule]) -> str:
        name = rules[0].policy.rulebase_name
        enabled = [r for r in rules if not r.policy.disabled]
        lines = [f"### {name}", f"{len(rules)} rules ({len(enabled)} enabled), in evaluation order:"]
        for rule in sorted(rules, key=lambda r: r.policy.order_key())[:25]:
            policy = rule.policy
            what = f" — {policy.action.upper()} {', '.join(policy.sources) or 'any'} → {', '.join(policy.destinations) or 'any'} on {', '.join(policy.services) or 'any'}"
            lines.append(self._rule_line(rule, what + (" (disabled)" if policy.disabled else "")))
        if len(rules) > 25:
            lines.append(f"- … and {len(rules) - 25} more")
        return "\n".join(lines)

    def explain_rule(self, rule: _Rule) -> str:
        policy = rule.policy
        expanded = rule.expanded

        def show(values: list[str], resolved: list[str]) -> str:
            text = ", ".join(display_value(v) for v in values) or "any"
            extra = [v for v in resolved if v not in values]
            if extra:
                sample = ", ".join(extra[:6]) + (f" +{len(extra) - 6}" if len(extra) > 6 else "")
                text += f" (resolves to {sample})"
            return text

        state = "disabled" if policy.disabled else "enabled"
        lines = [
            f"### Rule {policy.name}",
            f"{policy.action.upper()} · {state}"
            + (f" · rulebase {policy.rulebase_name}" if policy.rulebase_name else "")
            + (f" · {policy_ref(policy)}" if policy_ref(policy) else "")
            + (f" · context {rule.context.context_name}" if self.multi else ""),
            f"- **From zone:** {', '.join(policy.source_zones) or 'any'}",
            f"- **To zone:** {', '.join(policy.destination_zones) or 'any'}",
            f"- **Source:** {show(policy.sources, expanded.sources)}",
            f"- **Destination:** {show(policy.destinations, expanded.destinations)}",
            f"- **Service:** {show(policy.services, expanded.services)}",
            f"- **Logging:** {'on' if policy.logging_enabled else 'off' if policy.logging_observable else 'not stated in the export'}",
        ]
        if policy.matched_identities:
            lines.append(f"- **Users/groups:** {', '.join(policy.matched_identities)}")
        if policy.applications:
            lines.append(f"- **Applications:** {', '.join(policy.applications[:8])}")
        findings = self.findings_for(rule)
        if findings:
            lines.append(f"\n**{len(findings)} finding{'s' if len(findings) != 1 else ''} on this rule:**")
            for finding in findings[:8]:
                band = f"{finding.risk.band} · " if finding.risk else ""
                lines.append(f"- {band}{finding_link(finding, control_title(finding))}")
            advice = next((f.rule_advice for f in findings if getattr(f, "rule_advice", None)), None)
            lines.append(f"\n**What to do:** {advice or findings[0].recommendation}")
        else:
            lines.append("\nNo finding was raised on this rule.")
        return "\n".join(lines)

    def any_any(self) -> str:
        full = [f for f in self.actionable() if control_of(f) == "FRR-POLICY-001"]
        lines = []
        if full:
            lines.append(f"**{len(full)} enabled allow {'rules permit' if len(full) != 1 else 'rule permits'} any source, any destination and any service:**")
            lines += [f"- {finding_link(f, instance_label(f))}" + (f" — {f.risk.band}" if f.risk else "") for f in full[:_LIST_LIMIT]]
        else:
            lines.append("No enabled allow rule permits any source, any destination **and** any service.")

        def is_any(values: list[str]) -> bool:
            return not values or any(v.strip().lower() in _ANY for v in values)

        partial = [
            r for r in self.rules()
            if not r.policy.disabled and r.policy.action == "allow"
            and is_any(r.policy.sources) and is_any(r.policy.destinations) and not is_any(r.policy.services)
        ]
        if partial:
            lines.append(f"\n**{len(partial)} more {'allow' if len(partial) != 1 else 'allows'} any source to any destination but {'restrict' if len(partial) != 1 else 'restricts'} the service:**")
            lines += [self._rule_line(r, f" — service {', '.join(r.policy.services[:4])}") for r in partial[:_LIST_LIMIT]]
            if len(partial) > _LIST_LIMIT:
                lines.append(f"- … and {len(partial) - _LIST_LIMIT} more")
        return "\n".join(lines)

    def wanted_services(self, question: str) -> tuple[list[str], set[str], set[int]]:
        labels, names, ports = [], set(), set()
        for label, (words, service_ports) in SERVICES.items():
            if any(re.search(rf"\b{re.escape(word)}\b", question) for word in words):
                if label == "HTTP" and re.search(r"\bhttps\b", question) and not re.search(r"\bhttp\b", question):
                    continue
                labels.append(label)
                names.update(w.replace(" ", "") for w in words)
                ports.update(service_ports)
        for match in re.finditer(r"\b(?:port|tcp|udp)[\s/:]*(\d{1,5})\b", question):
            port = int(match.group(1))
            if port <= 65535:
                labels.append(f"port {port}")
                ports.add(port)
        return labels, names, ports

    def _zones_in(self, question: str) -> tuple[set[str], set[str], bool]:
        """Zones the question names on each side, and whether it means the internet."""
        known = {z.lower() for c in self.contexts for z in [*c.zones, *(d.name for d in c.zone_details)]}
        source, target = set(), set()
        from_part = re.search(r"\bfrom\s+(?:the\s+)?([\w.-]+)", question)
        to_part = re.search(r"\b(?:to|into|towards)\s+(?:the\s+)?([\w.-]+)", question)
        if from_part and from_part.group(1) in known:
            source.add(from_part.group(1))
        if to_part and to_part.group(1) in known:
            target.add(to_part.group(1))
        if not source and not target:
            for zone in known:
                if len(zone) >= 3 and re.search(rf"(?<![\w-]){re.escape(zone)}(?![\w-])", question):
                    source.add(zone)
        internet = bool(set(re.findall(r"[a-z]+", question)) & _UNTRUSTED_WORDS) and not source
        return source, target, internet

    def exposure(self, question: str) -> str | None:
        labels, names, ports = self.wanted_services(question)
        if not labels or not _ACCESS_VERBS.search(question):
            return None
        source_zones, target_zones, internet = self._zones_in(question)

        def service_hit(rule: _Rule) -> str | None:
            values = rule.expanded.services or ["any"]
            for value in values:
                shape = service_shape(value)
                if shape.is_any or shape.permits_every_protocol:
                    return "any service"
                if "ICMP" in labels and shape.permits_icmp:
                    return display_value(value)
                if shape.kind == "ports" and any(shape.covers_port(p) for p in ports):
                    return display_value(value)
                tokens = {t for t in re.split(r"[^a-z0-9]+", value.lower()) if t}
                if tokens & names:
                    return display_value(value)
            return None

        def side_ok(rule: _Rule) -> bool:
            policy = rule.policy
            zones = [z.lower() for z in policy.source_zones]
            if source_zones:
                if zones and not set(zones) & source_zones and "any" not in zones:
                    return False
            elif internet:
                if zones and "any" not in zones and not any(self._zone_is_internet(rule.context, z) for z in zones):
                    return False
            if target_zones:
                targets = [z.lower() for z in policy.destination_zones]
                if targets and not set(targets) & target_zones and "any" not in targets:
                    return False
            return True

        hits: list[tuple[_Rule, str]] = []
        inactive: dict[int, dict[str, str]] = {}
        for rule in self.rules():
            if rule.policy.disabled or rule.policy.action != "allow" or not rule.policy.enforced:
                continue
            if id(rule.context) not in inactive:
                inactive[id(rule.context)] = inactive_policy_ids(rule.context)
            if rule.policy.id in inactive[id(rule.context)]:
                continue
            if not side_ok(rule):
                continue
            matched = service_hit(rule)
            if matched:
                hits.append((rule, matched))

        what = " / ".join(labels)
        where = ""
        if source_zones:
            where = f" from {', '.join(sorted(z.upper() for z in source_zones))}"
        elif internet:
            where = " from the internet (WAN/untrusted zones or any source)"
        if target_zones:
            where += f" to {', '.join(sorted(z.upper() for z in target_zones))}"
        lines = []
        if hits:
            explicit = [h for h in hits if h[1] != "any service"]
            broad = [h for h in hits if h[1] == "any service"]
            lines.append(f"**Yes — {len(hits)} enabled allow {'rules permit' if len(hits) != 1 else 'rule permits'} {what}{where}.**")
            if explicit:
                lines.append(f"\nRules that name {what} explicitly:")
                lines += [self._rule_line(r, f" — `{m}`") for r, m in explicit[:_LIST_LIMIT]]
                if len(explicit) > _LIST_LIMIT:
                    lines.append(f"- … and {len(explicit) - _LIST_LIMIT} more")
            if broad:
                lines.append(f"\nRules that allow **any service**, so {what} too:")
                lines += [self._rule_line(r) for r, _ in broad[:_LIST_LIMIT]]
                if len(broad) > _LIST_LIMIT:
                    lines.append(f"- … and {len(broad) - _LIST_LIMIT} more")
        else:
            lines.append(f"**No enabled allow rule permits {what}{where}** in this export.")
        # Access to the firewall itself is configured apart from the rulebase.
        appliance = []
        for context in self.contexts:
            for zone in context.zone_details:
                services = {s.lower() for s in [*zone.admin_services, *zone.other_services]}
                if not services & {label.lower() for label in labels}:
                    continue
                if source_zones and zone.name.lower() not in source_zones:
                    continue
                if internet and not source_zones and (zone.zone_type or "").upper() != "WAN":
                    continue
                appliance.append(zone.name)
        if appliance:
            lines.append(
                f"\nThe firewall itself also accepts {what} on zone{'s' if len(appliance) > 1 else ''} "
                f"**{', '.join(appliance)}** (device access, configured outside the rules)."
            )
        lines.append(
            "\n_Matched on the rules' zones and resolved services. Address objects are not "
            "resolved against a specific host, so confirm the source addresses on each rule._"
        )
        return "\n".join(lines)

    def priority(self, question: str) -> str | None:
        band_match = re.search(r"\bp([1-4])\b", question)
        if not band_match and not re.search(r"\b(priority|priorities|most urgent|fix first|remediate first|top risks?|biggest risks?|next action|what should i (fix|do|remediate))\b", question):
            return None
        findings = self.actionable()
        if band_match:
            band = f"P{band_match.group(1)}"
            selected = [f for f in findings if f.risk and f.risk.band == band]
            if not selected:
                return f"There are no {band} findings in this review."
            return self._grouped(selected, f"**{len(selected)} {band} finding{'s' if len(selected) != 1 else ''}**")
        return self._grouped(findings, "**What to fix first**, by priority", controls=5, with_fix=True)

    def _grouped(self, findings: list[ExplainedFinding], heading: str, controls: int = 12, with_fix: bool = False) -> str:
        groups: "OrderedDict[str, list[ExplainedFinding]]" = OrderedDict()
        for finding in findings:
            groups.setdefault(control_of(finding), []).append(finding)
        lines = [f"{heading} across {len(groups)} control{'s' if len(groups) != 1 else ''}:"]
        for index, (control, items) in enumerate(list(groups.items())[:controls], start=1):
            top = items[0]
            band = top.risk.band if top.risk else "—"
            names = ", ".join(finding_link(f, instance_label(f)) for f in items[:6])
            more = f" +{len(items) - 6} more" if len(items) > 6 else ""
            lines.append(f"{index}. **{band} · {control_title(top)}** — {len(items)} instance{'s' if len(items) != 1 else ''}: {names}{more}")
            if with_fix:
                lines.append(f"   - _Fix:_ {getattr(top, 'rule_advice', None) or top.recommendation}")
        if len(groups) > controls:
            lines.append(f"\n… and {len(groups) - controls} more control(s).")
        return "\n".join(lines)

    def counts(self, question: str) -> str | None:
        if not re.search(r"\bhow many\b|\bcount\b|\bnumber of\b", question):
            return None
        rules = self.rules()
        findings = self.actionable()
        bands: dict[str, int] = {}
        for finding in findings:
            if finding.risk:
                bands[finding.risk.band] = bands.get(finding.risk.band, 0) + 1
        if re.search(r"\b(rule|rules|polic)", question) and "finding" not in question:
            enabled = [r for r in rules if not r.policy.disabled]
            allow = [r for r in enabled if r.policy.action == "allow"]
            return (
                f"**{len(rules)} rules** in this export: {len(enabled)} enabled "
                f"({len(allow)} allow, {len(enabled) - len(allow)} deny/other) and {len(rules) - len(enabled)} disabled."
            )
        if re.search(r"\b(zone|zones)\b", question):
            zones = sorted({z for c in self.contexts for z in c.zones})
            return f"**{len(zones)} zones:** {', '.join(zones) or 'none extracted'}."
        if re.search(r"\binterface", question):
            total = sum(len(c.interfaces) for c in self.contexts)
            addressed = sum(1 for c in self.contexts for i in c.interfaces if i.ip_address)
            return f"**{total} interfaces**, {addressed} with an IP address."
        controls = {control_of(f) for f in findings}
        band_text = ", ".join(f"{band} {bands[band]}" for band in sorted(bands, key=lambda b: _BAND_RANK.get(b, 9)))
        return (
            f"**{len(controls)} distinct findings** (controls) across **{len(findings)} affected rules or settings**"
            + (f" — {band_text}" if band_text else "")
            + f". {len(self.result.findings) - len(findings)} informational item(s) are not counted."
        )

    def summary(self) -> str:
        inventory = self.result.inventory
        findings = self.actionable()
        controls = {control_of(f) for f in findings}
        bands: dict[str, int] = {}
        for finding in findings:
            if finding.risk:
                bands[finding.risk.band] = bands.get(finding.risk.band, 0) + 1
        rules = self.rules()
        device = inventory.device_name or inventory.system_settings.hostname or "the device"
        lines = [
            f"### Review of {device}",
            f"The deterministic review of this {inventory.device_type or self.result.vendor} export "
            f"({len(rules)} rules, {len(self.contexts)} context{'s' if len(self.contexts) != 1 else ''}) found "
            f"**{len(controls)} distinct findings** affecting **{len(findings)} rules or settings**.",
        ]
        if bands:
            lines.append(
                "- " + " · ".join(
                    f"**{band}** {bands[band]}" for band in sorted(bands, key=lambda b: _BAND_RANK.get(b, 9))
                ) + " (P1 = fix first, P2 = plan now)"
            )
        if findings:
            lines.append("\n**Top risks:**")
            seen: set[str] = set()
            for finding in findings:
                control = control_of(finding)
                if control in seen:
                    continue
                seen.add(control)
                count = sum(1 for f in findings if control_of(f) == control)
                band = finding.risk.band if finding.risk else "—"
                lines.append(f"- {band} · {finding_link(finding, control_title(finding))} — {count} instance{'s' if count != 1 else ''}")
                if len(seen) == 3:
                    break
        manual = sum(1 for f in self.result.findings if f.assessment_status == "manual_validation")
        if manual:
            lines.append(f"\n{manual} item(s) need confirming on the device (the export could not settle them).")
        return "\n".join(lines)

    def answer(self, question: str) -> str | None:
        """Answers for the intents above, in order of specificity."""
        if re.search(r"\bany\s*(?:to|/|-|→|and)?\s*any\b|\bfully open\b|\bwide open\b", question):
            return self.any_any()
        exposure = self.exposure(question)
        if exposure:
            return exposure
        priority = self.priority(question)
        if priority:
            return priority
        counts = self.counts(question)
        if counts:
            return counts
        if re.search(r"\b(summar|overview|brief|executive|tl;?dr|at a glance)", question) and not re.search(
            r"\b(inventory|asset|interface|zone|route|compliance|checklist|coverage|topology)", question
        ):
            return self.summary()
        if re.search(r"\b(highest|most severe|worst|top) (severity |risk |)?(finding|issue|risk)\b", question):
            findings = self.actionable()
            return self.explain_finding(findings[0], question) if findings else "No actionable findings were raised."
        return None
