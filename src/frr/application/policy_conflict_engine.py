import ipaddress
import re
from bisect import bisect_right

from frr.application.flow_semantics import _network_from_pair, _port_spans, plausible_range
from frr.application.rule_catalog import RuleCatalog
from frr.application.rule_positions import (
    assign_positions,
    describe_schedule,
    inactive_policy_ids,
    rule_ref,
)
from frr.application.rule_qualifiers import qualifier_relation
from frr.application.rule_relation import RuleIndex, build_relation, relation_title
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding, PolicyConflict, PolicyConflictSummary
from frr.infrastructure.parsers.generic import HeuristicParser

#: Ports written by name.  Cisco writes most ports this way (`eq www`,
#: `port-object eq domain`), and a name the table lacks matched only the same
#: name -- so `tcp/www` was never inside `tcp/1-1024`.
PORT_NAMES = {**HeuristicParser._ASA_PORT_NAMES, "rdp": 3389}


class _Outline:
    """What one dimension of a rule could possibly meet: a necessary test only.

    Two value lists overlap when a value is `any`, two values share their text
    or a name, or two address / port spans intersect. If neither side is `any`,
    no text or name is shared and the outer bounds of the spans do not
    intersect, no pair can overlap -- so the pair of rules is skipped without
    comparing value by value. Anything that might overlap is still compared in
    full, so the result is unchanged.
    """

    __slots__ = ("any", "texts", "bounds")

    def __init__(self, values) -> None:
        self.any = any(value.is_any for value in values)
        self.texts = frozenset(value.raw for value in values) | frozenset().union(*(value.names for value in values))
        bounds: dict = {}
        for value in values:
            for version, first, last in value.spans:
                low, high = bounds.get(("a", version), (first, last))
                bounds[("a", version)] = (min(low, first), max(high, last))
            for _protocol, first, last in value.services:
                low, high = bounds.get("p", (first, last))
                bounds["p"] = (min(low, first), max(high, last))
        self.bounds = bounds

    def may_meet(self, other: "_Outline") -> bool:
        if self.any or other.any or self.texts & other.texts:
            return True
        for key, (low, high) in self.bounds.items():
            theirs = other.bounds.get(key)
            if theirs and low <= theirs[1] and theirs[0] <= high:
                return True
        return False


class PreparedValue:
    """One source/destination/service value, parsed once.

    ``_overlap`` and ``_covers`` sit in an O(n^2) loop over policy pairs, and
    every expanded address group multiplies the work again.  Re-parsing the
    same strings with ``ipaddress`` and ``re`` inside that loop dominated the
    runtime of a review: a 1,434-rule FortiGate export spent over eight minutes
    here.  Values are therefore normalised once per policy and the inner loop
    only compares prepared objects.

    A value may hold several parts: an address object can be a comma list or a
    range (``10.1.1.5-10.1.1.9``, ``10.1.155.120-122``), a service ``tcp/udp/53``
    or ``tcp/80,443``.  Read as one network or one port span, every such value
    was unparseable and matched only a value spelt identically -- so a /16
    above a range inside it was never a shadow, and FortiOS's ``tcp/5022-25``
    (5022-5025) was an inverted span that matched nothing.  Parts the value
    names but no parser can read (an FQDN, an undefined object) are kept as
    ``names``: they match the same name and nothing else, so an unread part
    can never make a rule cover more than it does.
    """

    __slots__ = ("raw", "is_any", "networks", "spans", "services", "names")

    def __init__(self, raw: str, kind: str) -> None:
        self.raw = raw.lower()
        self.is_any = self.raw.strip() in _ANY_VALUES
        self.networks: tuple = ()
        #: The addresses as merged ``(version, first, last)`` integer spans,
        #: so the pairwise loop compares integers, never ``ipaddress`` objects.
        self.spans: tuple = ()
        self.services: tuple = ()
        self.names: frozenset[str] = frozenset()
        if self.is_any:
            if kind == "service":
                self.services = (("ip", 0, 65535),)
            return
        if kind == "address":
            networks, names = _parse_addresses(raw)
            self.networks = tuple(networks)
            self.spans = _merge_spans(
                (n.version, int(n.network_address), int(n.broadcast_address)) for n in networks
            )
            self.names = frozenset(names)
        else:
            services, names = _parse_services(self.raw)
            self.services = tuple(services)
            self.names = frozenset(names)

    @property
    def network(self):
        """The single network this value is, or ``None`` when it is not exactly one."""
        return self.networks[0] if len(self.networks) == 1 and not self.names else None

    @property
    def service(self):
        """The single ``(protocol, low, high)`` span, or ``None`` when it is not exactly one."""
        return self.services[0] if len(self.services) == 1 and not self.names else None

    @property
    def complete(self) -> bool:
        """Every part of the value was read."""
        return not self.names


_ANY_VALUES = {"any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"}


def _merge_spans(spans) -> tuple:
    """Sort ``(key, first, last)`` spans and join the ones that touch or overlap."""
    merged: list[list] = []
    for key, first, last in sorted(spans):
        if merged and merged[-1][0] == key and first <= merged[-1][2] + 1:
            merged[-1][2] = max(merged[-1][2], last)
        else:
            merged.append([key, first, last])
    return tuple(tuple(item) for item in merged)

#: IP protocol numbers a service may name instead of a port.
_IP_PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 132: "sctp"}

_RANGE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){0,3})")


def _parse_addresses(raw: str) -> tuple[list, list[str]]:
    """Networks a value covers, and the parts that could not be read."""
    networks: list = []
    names: list[str] = []
    for part in re.split(r"\s*,\s*", raw.strip()):
        if not part:
            continue
        read = _read_address(part)
        if read is None:
            names.append(part.lower())
        else:
            networks.extend(read)
    return networks, names


def _read_address(part: str) -> list | None:
    if part.lower() in _ANY_VALUES:
        return [ipaddress.ip_network("0.0.0.0/0")]
    match = _RANGE.fullmatch(part)
    if match:
        start, end = match.groups()
        if end.count(".") < 3:
            end = ".".join(start.split(".")[: 3 - end.count(".")] + end.split("."))
        try:
            first, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
            if int(last) < int(first) or not plausible_range(first, last):
                return None
            return list(ipaddress.summarize_address_range(first, last))
        except ValueError:
            return None
    pieces = part.split()
    if len(pieces) == 2:
        # FortiOS and ASA write `10.0.1.0 255.255.255.0`; IOS writes a
        # wildcard. Unread, a subnet only ever matched a value spelt
        # identically, so a /24 above a host in it was never a shadow.
        network = _network_from_pair(pieces[0], pieces[1])
        return [network] if network is not None else None
    try:
        return [ipaddress.ip_network(part, strict=False)]
    except ValueError:
        return None


def _name_range(port: str) -> tuple[str, str]:
    """``www-https`` -> ``("www", "https")``; a name may itself hold a hyphen."""
    for index in range(1, len(port)):
        if port[index] == "-":
            first, second = port[:index], port[index + 1:]
            if (first in PORT_NAMES or first.isdigit()) and (second in PORT_NAMES or second.isdigit()):
                return first, second
    return port, port


def _parse_services(lowered: str) -> tuple[list, list[str]]:
    services: list = []
    names: list[str] = []
    for part in re.split(r"\s*,\s*(?=[a-z])", lowered.strip()):
        if not part:
            continue
        read = _parse_service(part)
        if read is None:
            names.append(part)
        else:
            services.extend(read)
    return services, names


def _parse_service(lowered: str) -> list | None:
    """``(protocol, low, high)`` spans for one service value; ``None`` if unread.

    Reads ``tcp/443``, ``tcp/udp/53``, ``tcp/80,443``, ``tcp/80 443``,
    ``tcp/1:1024``, ``tcp/https`` and FortiOS's ``tcp/5022-25``.
    """
    match = re.match(r"((?:(?:tcp|udp|sctp|ip|icmp)/)*(?:tcp|udp|sctp|ip|icmp))(?:/(.+))?$", lowered.strip())
    if not match:
        return None
    protocols = match.group(1).split("/")
    port = (match.group(2) or "").strip()
    if protocols == ["ip"] and port.isdigit():
        # `ip/1` is IP protocol 1 -- ICMP -- not IP with a port. Read as "ip"
        # it matched every protocol, so an ICMP-only service covered NFS.
        number = int(port)
        if number == 0:
            return [("ip", 0, 65535)]
        return [(_IP_PROTOCOLS.get(number, f"proto{number}"), 0, 65535)]
    if "ip" in protocols or "icmp" in protocols or not port:
        return [(protocol, 0, 65535) for protocol in protocols]
    if port in PORT_NAMES:
        spans = [(PORT_NAMES[port], PORT_NAMES[port])]
    elif re.fullmatch(r"[a-z0-9-]+-[a-z0-9-]+", port) and any(part in PORT_NAMES for part in _name_range(port)):
        low, high = (PORT_NAMES.get(part, int(part) if part.isdigit() else None) for part in _name_range(port))
        if low is None or high is None:
            return None
        spans = [(low, high)]
    else:
        spans = list(_port_spans(port.replace(":", "-")))
        if not spans:
            return None
    return [(protocol, low, high) for protocol in protocols for low, high in spans]


def _span_covered(spans, span) -> bool:
    """One ``(protocol, low, high)`` lies inside the union of ``spans``."""
    protocol, low, high = span
    ranges = sorted((item[1], item[2]) for item in spans if item[0] == protocol or item[0] == "ip")
    reach = low
    for first, last in ranges:
        if first > reach:
            break
        reach = max(reach, last + 1)
        if reach > high:
            return True
    return False


class PolicyConflictEngine:
    def __init__(self, catalog: RuleCatalog | None = None) -> None:
        self.catalog = catalog or RuleCatalog.load()
        # Keyed on the raw value text, so two rules naming the same object hit
        # the same entry.  A rulebase names far fewer distinct addresses and
        # services than it has rule pairs, which is what makes this worth
        # caching at all: on a 1,895-rule export the quadratic asked the same
        # questions 24 million times.
        self._overlap_cache: dict[tuple[str, str, str], bool] = {}
        self._span_cache: dict[int, tuple] = {}
        self._work = 0
        self._covers_cache: dict[tuple[str, str, str], bool] = {}

    def _prepare(self, policy) -> tuple[list, list, list]:
        return (
            [PreparedValue(value, "address") for value in (policy.sources or ["any"])],
            [PreparedValue(value, "address") for value in (policy.destinations or ["any"])],
            [PreparedValue(value, "service") for value in (policy.services or ["any"])],
        )

    #: Rules in one scope above which the pairwise pass is not attempted.
    #: The comparison is quadratic, so 2,000 rules is already two million
    #: comparisons (a few seconds); the 8,842-rule ACL on a real ASA here is
    #: thirty-nine million and the review does not return at all.
    MAX_SCOPE_POLICIES = 2000
    #: Value comparisons one scope may spend.  Rule counts alone do not bound
    #: the work once object groups are expanded: on a 38,771-rule FTD export
    #: every scope was under the rule limit, yet rules carrying expanded groups
    #: of hundreds of members made the pass run for over twenty minutes and
    #: hold 3.5 GB.  Past the budget the scope is reported as partly assessed.
    #: Single-network address lists are answered by binary search
    #: (``_span_index``) and cost one unit per value, so the budget is spent
    #: only by lists that need the pairwise scan.
    MAX_SCOPE_WORK = 60_000_000
    #: Partial overlaps kept per scope, a memory guard only: the largest real
    #: FortiGate policy tested (1,434 rules) has 7,950 and every one is kept.
    #: Past it the rest are counted rather than stored.
    MAX_PARTIAL_PER_SCOPE = 50_000

    def build(self, contexts: list[CommonFirewallModel]) -> PolicyConflictSummary:
        conflicts = []
        not_analysed: list[str] = []
        self._uncounted_partial = 0
        for model in contexts:
            if any(policy.position is None for policy in model.security_policies):
                assign_positions(model)
            policies = sorted(
                [item for item in model.security_policies if not item.disabled],
                key=lambda item: item.order_key(),
            )
            # Bucket by scope first.  The scope check used to sit inside the
            # inner loop, so a rulebase split across many ACLs still paid the
            # full quadratic cost to discard almost every pair.
            buckets: dict[tuple, list] = {}
            for policy in policies:
                buckets.setdefault(self._scope(policy), []).append(policy)
            for scoped in buckets.values():
                if len(scoped) > self.MAX_SCOPE_POLICIES:
                    label = self._scope_label(model, scoped[0])
                    not_analysed.append(
                        f"{label}: {len(scoped)} rules exceeds the {self.MAX_SCOPE_POLICIES}-rule "
                        "limit for rule-ordering analysis, so shadowing and action conflicts were "
                        "not assessed in this rulebase"
                    )
                    continue
                stopped = self._compare_scope(model, scoped, conflicts)
                if stopped:
                    label = self._scope_label(model, scoped[0])
                    not_analysed.append(
                        f"{label}: rule-ordering analysis stopped at rule {stopped} of {len(scoped)} "
                        f"after {self.MAX_SCOPE_WORK:,} address and service comparisons (expanded "
                        "object groups); shadowing and action conflicts below that rule were not assessed"
                    )
        counts = {kind: len([item for item in conflicts if item.conflict_type == kind]) for kind in ("full-shadow", "partial-shadow", "action-conflict")}
        counts["partial-shadow"] += self._uncounted_partial
        return PolicyConflictSummary(conflicts=conflicts, type_counts=counts, not_analysed=not_analysed)

    def _compare_scope(self, model, policies, conflicts) -> int | None:
            prepared = {id(policy): self._prepare(policy) for policy in policies}
            schedules = {item.name: item for item in getattr(model, "schedules", None) or []}
            # A rule whose schedule has ended takes no traffic, so it cannot
            # hide or override anything. It can still be the later rule: its
            # intent (time-limited access) is what an always-on rule defeats.
            inactive = inactive_policy_ids(model)
            outline = {key: tuple(_Outline(values) for values in dims) for key, dims in prepared.items()}
            self._work = 0
            self._span_cache = {}
            partial_kept = 0
            for index, later in enumerate(policies):
                if self._work > self.MAX_SCOPE_WORK:
                    return index + 1
                later_dims = prepared[id(later)]
                later_outline = outline[id(later)]
                for earlier in policies[:index]:
                    if earlier.id in inactive:
                        continue
                    # Cheap necessary test first: rules whose address or port
                    # ranges cannot meet in some dimension cannot overlap, and
                    # the value-by-value comparison below would only confirm it.
                    earlier_outline = outline[id(earlier)]
                    if not all(mine.may_meet(theirs) for mine, theirs in zip(earlier_outline, later_outline, strict=True)):
                        continue
                    earlier_dims = prepared[id(earlier)]
                    source = self._dimension(earlier_dims[0], later_dims[0], "address")
                    if not source[0]:
                        continue
                    destination = self._dimension(earlier_dims[1], later_dims[1], "address")
                    if not destination[0]:
                        continue
                    service = self._dimension(earlier_dims[2], later_dims[2], "service")
                    if not all(item[0] for item in (source, destination, service)):
                        continue
                    # Application, user/group and schedule: rules that agree on
                    # addresses and ports can still match different traffic.
                    qualifies, qualified_cover = qualifier_relation(earlier, later)
                    if not qualifies:
                        continue
                    full = qualified_cover and all(item[1] for item in (source, destination, service))
                    if earlier.action.lower() != later.action.lower():
                        conflict_type = "action-conflict"
                    elif full:
                        conflict_type = "full-shadow"
                    else:
                        conflict_type = "partial-shadow"
                        partial_kept += 1
                        if partial_kept > self.MAX_PARTIAL_PER_SCOPE:
                            self._uncounted_partial += 1
                            continue
                    scope = self._scope_label(model, earlier)
                    conflicts.append(
                        PolicyConflict(
                            id=f"{scope}:{earlier.id}:{later.id}:{conflict_type}",
                            conflict_type=conflict_type,
                            earlier_policy_id=earlier.id,
                            earlier_policy_name=earlier.name,
                            later_policy_id=later.id,
                            later_policy_name=later.name,
                            earlier_sequence=earlier.sequence,
                            later_sequence=later.sequence,
                            earlier_position=earlier.position,
                            later_position=later.position,
                            earlier_schedule=describe_schedule(earlier.schedule, schedules),
                            later_schedule=describe_schedule(later.schedule, schedules),
                            rulebase_name=later.rulebase_name,
                            scope=scope,
                            source_overlap=source[2], destination_overlap=destination[2], service_overlap=service[2],
                            earlier_action=earlier.action, later_action=later.action,
                            explanation=self._explanation(conflict_type, earlier, later, full),
                            device_name=model.device_name,
                            context_name=model.context_name,
                        )
                    )

    def findings(
        self,
        summary: PolicyConflictSummary,
        raw_contexts: list[CommonFirewallModel] | None = None,
    ) -> list[Finding]:
        """``raw_contexts`` are the rules as written, so the finding can name
        the objects the operator used rather than the addresses they resolve to."""
        index = RuleIndex(raw_contexts or [])
        findings = []
        rule_ids = {"full-shadow": "FRR-POLICY-003", "action-conflict": "FRR-POLICY-013"}
        grouped: dict[tuple[str, str, str, str], list[PolicyConflict]] = {}
        partial: dict[tuple[str, str], list[PolicyConflict]] = {}
        for conflict in summary.conflicts:
            # An opposite action is a confirmed high-risk ordering problem only
            # when the earlier rule fully controls the later rule's traffic.
            # Partial intersections remain in the technical conflict summary,
            # but are not promoted to confirmed vulnerabilities.
            if conflict.conflict_type == "action-conflict" and "fully controls" not in conflict.explanation:
                continue
            if conflict.conflict_type == "partial-shadow":
                partial.setdefault((conflict.scope, conflict.context_name or ""), []).append(conflict)
                continue
            key = (
                conflict.scope,
                conflict.later_policy_id,
                conflict.conflict_type,
                conflict.context_name or "",
            )
            grouped.setdefault(key, []).append(conflict)

        for conflicts in grouped.values():
            # The rule the device reaches first is the one that takes the
            # traffic; any others covering it are named, not compared.
            conflicts = sorted(
                conflicts, key=lambda item: index.positions.get(item.earlier_policy_id, 10**9)
            )
            conflict = conflicts[0]
            rule = self.catalog.get(rule_ids[conflict.conflict_type])
            earlier = index.policies.get(conflict.earlier_policy_id)
            later = index.policies.get(conflict.later_policy_id)
            relation = (
                build_relation(
                    index, earlier, later, conflict.conflict_type,
                    also=[item.earlier_policy_name for item in conflicts[1:]],
                )
                if earlier is not None and later is not None
                else None
            )
            evidence = [
                Evidence(location=conflict.later_policy_id, detail=item.explanation)
                for item in conflicts
            ]
            if relation is not None:
                # The rule that takes the traffic, so its lines are proved and
                # it can be opened beside the rule it hides.
                evidence.append(
                    Evidence(
                        location=conflict.earlier_policy_id,
                        detail=(
                            f"{relation.earlier.name} is evaluated first"
                            + (f" (position {relation.earlier.position} of {relation.earlier.total})"
                               if relation.earlier.position else "")
                            + f" and takes the traffic of {relation.later.name}"
                            + (f" (position {relation.later.position})" if relation.later.position else "")
                            + "."
                        ),
                    )
                )
            description = rule.description
            if len(conflicts) > 1:
                description = (
                    f"{description} {len(conflicts)} earlier rules cover this rule; the first "
                    "one reached is compared."
                )
            findings.append(
                Finding(
                    id=f"{rule.id}:{conflict.scope}:{conflict.later_policy_id}",
                    title=rule.title.format(
                        policy_name=relation_title(relation) if relation else conflict.later_policy_name
                    ),
                    severity=rule.severity, description=description,
                    evidence=evidence,
                    benchmark_basis=rule.benchmarks, compliance=rule.compliance, references=rule.references,
                    rulebase_name=conflict.rulebase_name, policy_sequence=conflict.later_sequence,
                    attribution_confidence=conflict.confidence,
                    device_name=conflict.device_name,
                    context_name=conflict.context_name,
                    rule_relation=relation,
                    recommendation_override=relation.verdict if relation else None,
                )
            )
        findings.extend(self._partial_shadow_findings(partial))
        return findings

    def _partial_shadow_findings(self, grouped: dict[tuple[str, str], list[PolicyConflict]]) -> list[Finding]:
        """Report partial overlap once per evaluation scope, not once per rule.

        Both rules take the same decision, so partial overlap is rulebase
        hygiene rather than an exposure.  Reported per affected rule it was the
        single largest class in the output: 319 of the 931 findings on a
        1,434-rule FortiGate, crowding out the 184 high-severity ones.  The
        class is therefore one finding per scope, carrying every affected rule
        as evidence, ordered worst first so the table is still actionable.
        """
        findings = []
        rule = self.catalog.get("FRR-POLICY-012")
        for (scope, context), conflicts in grouped.items():
            affected: dict[str, list[PolicyConflict]] = {}
            for conflict in conflicts:
                affected.setdefault(conflict.later_policy_id, []).append(conflict)
            ordered = sorted(affected.values(), key=lambda items: (-len(items), str(items[0].later_policy_name)))
            evidence = [
                Evidence(location=items[0].later_policy_id, detail=self._partial_shadow_detail(items))
                for items in ordered
            ]
            first = ordered[0][0]
            findings.append(
                Finding(
                    id=f"{rule.id}:{scope}",
                    title=rule.title.format(count=len(affected), scope=self._scope_title(first)),
                    severity=rule.severity,
                    description=(
                        f"{rule.description} {len(affected)} rules in this scope are affected by "
                        f"{len(conflicts)} overlapping earlier rules."
                    ),
                    evidence=evidence,
                    benchmark_basis=rule.benchmarks, compliance=rule.compliance, references=rule.references,
                    rulebase_name=first.rulebase_name,
                    attribution_confidence=first.confidence,
                    device_name=first.device_name,
                    context_name=context or None,
                )
            )
        return findings

    def _scope_title(self, conflict: PolicyConflict) -> str:
        """Name the scope for a report title, not for a finding identifier.

        ``_scope_label`` is a four-part key that has to stay unique; read out
        loud in a heading it is noise.  Only the parts an assessor recognises
        belong in the title.
        """
        parts = [conflict.context_name or conflict.device_name, conflict.rulebase_name]
        named = [str(part) for part in parts if part]
        return ", ".join(dict.fromkeys(named)) or "default rulebase"

    def _partial_shadow_detail(self, conflicts: list[PolicyConflict]) -> str:
        later = conflicts[0]
        if len(conflicts) == 1:
            return later.explanation
        shown = conflicts[:3]
        names = ", ".join(f"{item.earlier_policy_name} {rule_ref(item.earlier_position, item.earlier_sequence) or '#?'}" for item in shown)
        extra = len(conflicts) - len(shown)
        return (
            f"Rule {later.later_policy_name} {rule_ref(later.later_position, later.later_sequence) or '#?'} partly overlaps "
            f"{len(conflicts)} earlier rules with the same action: {names}"
            + (f" and {extra} more." if extra else ".")
        )

    def _scope(self, policy):
        explicit = (policy.rulebase_name, policy.attached_interface, policy.direction, policy.vrf, tuple(sorted(z.lower() for z in policy.source_zones)), tuple(sorted(z.lower() for z in policy.destination_zones)))
        return explicit if any(value for value in explicit[:4]) or explicit[4] or explicit[5] else ("default",)

    def _scope_label(self, model, policy):
        context = model.context_name or model.device_name or "default"
        return "/".join(str(value) for value in (context, policy.rulebase_name or "security", policy.attached_interface or "any-interface", policy.direction or "forward"))

    #: How many overlapping value pairs are kept for the explanation.  The
    #: inner loop used to run to the end of the earlier rule's values purely to
    #: keep appending strings, long after ``matched`` and ``covered`` had both
    #: been decided.  The explanation shows a handful, so collecting thousands
    #: bought nothing and cost the whole quadratic.
    MAX_OVERLAP_SAMPLES = 8

    def _span_index(self, values):
        """Sorted single-span addresses of a value list, or ``None``.

        Only a list whose every value is exactly one readable network (no
        ``any``, no unread name) qualifies.  For such a list "some earlier
        value overlaps this one" and "some earlier value contains this one"
        are interval questions: sorted by first address, with the running
        maximum of last addresses, each is a binary search.  The pairwise scan
        it replaces was the whole cost of a review once object groups expanded
        into hundreds of hosts per rule.
        """
        cached = self._span_cache.get(id(values))
        if cached is not None and cached[0] is values:
            return cached[1]
        index = None
        if values and all(not v.is_any and not v.names and len(v.spans) == 1 for v in values):
            by_version: dict[int, list[tuple[int, int]]] = {}
            for value in values:
                version, first, last = value.spans[0]
                by_version.setdefault(version, []).append((first, last))
            index = {}
            for version, items in by_version.items():
                items.sort()
                running, highest = [], -1
                for _first, last in items:
                    highest = max(highest, last)
                    running.append(highest)
                index[version] = ([first for first, _ in items], running)
        self._span_cache[id(values)] = (values, index)
        return index

    def _dimension_spans(self, earlier, later, index):
        """``_dimension`` for two single-span address lists; same result."""
        overlaps: list[str] = []
        covers_all = True
        for later_value in later:
            version, low, high = later_value.spans[0]
            matched = covered = False
            entry = index.get(version)
            if entry:
                firsts, running = entry
                reach = bisect_right(firsts, high)
                matched = reach > 0 and running[reach - 1] >= low
                if matched:
                    start = bisect_right(firsts, low)
                    covered = start > 0 and running[start - 1] >= high
            if matched and len(overlaps) < self.MAX_OVERLAP_SAMPLES:
                # The samples, in the order the pairwise scan found them.
                for earlier_value in earlier:
                    span = earlier_value.spans[0]
                    if span[0] == version and span[1] <= high and low <= span[2]:
                        overlaps.append(f"{earlier_value.raw} \u2229 {later_value.raw}")
                        if len(overlaps) >= self.MAX_OVERLAP_SAMPLES:
                            break
                self._work += len(earlier)
            self._work += 1
            if not matched or not covered:
                covers_all = False
        return bool(overlaps), covers_all, list(dict.fromkeys(overlaps))

    def _dimension(self, earlier, later, kind):
        if kind == "address":
            index = self._span_index(earlier)
            if index is not None and self._span_index(later) is not None:
                return self._dimension_spans(earlier, later, index)
        self._work += len(earlier) * len(later)
        overlaps = []
        covers_all = True
        for later_value in later:
            matched = False
            covered = False
            for earlier_value in earlier:
                if self._overlap(earlier_value, later_value, kind):
                    matched = True
                    if len(overlaps) < self.MAX_OVERLAP_SAMPLES:
                        overlaps.append(f"{earlier_value.raw} \u2229 {later_value.raw}")
                if not covered and self._covers(earlier_value, later_value, kind):
                    covered = True
                # Both questions are answered and the sample is full: every
                # further comparison changes nothing this function returns.
                if matched and covered and len(overlaps) >= self.MAX_OVERLAP_SAMPLES:
                    break
            if not matched or not covered:
                covers_all = False
        return bool(overlaps), covers_all, list(dict.fromkeys(overlaps))

    def _overlap(self, left, right, kind):
        key = (left.raw, right.raw, kind)
        cached = self._overlap_cache.get(key)
        if cached is None:
            cached = self._overlap_cache[key] = self._overlap_uncached(left, right, kind)
        return cached

    def _overlap_uncached(self, left, right, kind):
        if left.is_any or right.is_any or left.raw == right.raw:
            return True
        if left.names & right.names:
            return True
        if kind == "address":
            return any(
                a[0] == b[0] and a[1] <= b[2] and b[1] <= a[2]
                for a in left.spans
                for b in right.spans
            )
        return any(
            (first[0] == second[0] or "ip" in {first[0], second[0]})
            and max(first[1], second[1]) <= min(first[2], second[2])
            for first in left.services
            for second in right.services
        )

    def _covers(self, left, right, kind):
        key = (left.raw, right.raw, kind)
        cached = self._covers_cache.get(key)
        if cached is None:
            cached = self._covers_cache[key] = self._covers_uncached(left, right, kind)
        return cached

    def _covers_uncached(self, left, right, kind):
        """Every part of ``right`` lies inside ``left``.

        A part of ``right`` that could not be read is covered only by the same
        name on ``left``: what it stands for is unknown, so it cannot be shown
        to sit inside a network or a port span.
        """
        if left.is_any:
            return True
        if right.is_any:
            return False
        if left.raw == right.raw:
            return True
        if not right.names <= left.names:
            return False
        if kind == "address":
            if not right.spans:
                return bool(right.names)
            # Left spans are merged, so a network spanning two adjacent left
            # parts is found inside the one span they join into.
            return all(
                any(a[0] == b[0] and a[1] <= b[1] and b[2] <= a[2] for a in left.spans)
                for b in right.spans
            )
        if not right.services:
            return bool(right.names)
        return all(_span_covered(left.services, span) for span in right.services)

    def _explanation(self, kind, earlier, later, full):
        if kind == "action-conflict":
            effect = "fully controls" if full else "overlaps"
            return f"Earlier rule {earlier.name} ({earlier.action}) {effect} traffic also matched by later rule {later.name} ({later.action})."
        if kind == "full-shadow":
            return f"Earlier rule {earlier.name} fully covers source, destination, and service traffic matched by {later.name}."
        return f"Earlier rule {earlier.name} overlaps part of the traffic matched by {later.name}; the remaining traffic may still reach the later rule."
