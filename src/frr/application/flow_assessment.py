"""Network-flow test cases, reported as pass and fail rather than only as findings.

The deterministic checks report a condition when they find one, so a rulebase
that is clean on a control produces silence -- and silence reads the same
whether the control passed or was never evaluated.  Nipper's network-filtering
issues are the part of a review where that matters most: an assessor needs to
see that "does any rule permit ICMP everywhere?" was asked, not just that
nothing was said about it.

This module states the flow test cases explicitly, evaluates every one of them
against the rulebase, and records the outcome for each:

``fail``
    At least one enabled allow rule matches.
``pass``
    Allow rules were evaluated and none matched.
``not_assessed``
    There was nothing to evaluate, so no claim is made either way.

The catalogue is aligned to Nipper's ``FILTERRULE-*`` issue family so the two
reports can be compared test case by test case.  Where the definition
deliberately differs, the test case carries a ``scope_note`` saying so.
"""

from collections.abc import Callable
from dataclasses import dataclass

from frr.application.flow_catalog import (
    ADMINISTRATIVE,
    CLEAR_TEXT,
    DATABASE,
    REMOTE_DESKTOP,
    SENSITIVE,
    UNNECESSARY,
    ServiceCategory,
)
from frr.application.flow_semantics import ServiceShape, address_shape, service_shape
from frr.application.text import count_noun, plural
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import (
    FlowAssessmentSummary,
    FlowRuleReference,
    FlowTestResult,
    Severity,
)

#: Most rules a single test case lists individually.  The full count is always
#: reported; the list is capped so that one test case on a 1,434-rule export
#: does not become the whole report.
MATCH_LIMIT = 50

#: Widest block counted as ordinary segment granularity by the "whole subnet"
#: test cases.  Nipper reports every subnet, including a /24; on a real
#: enterprise rulebase that is most rules and stops distinguishing the rule
#: that opens a /12.  The threshold is stated in the test case so the reader
#: knows exactly what was asked.
IPV4_SEGMENT_PREFIX = 24
IPV6_SEGMENT_PREFIX = 64


@dataclass(frozen=True)
class _Match:
    detail: str
    basis: str = "explicit"
    #: The matched services one by one -- ``http (tcp/80)`` -- so the advice
    #: can name them without re-parsing ``detail``.
    items: tuple[str, ...] = ()


Matcher = Callable[[SecurityPolicy], _Match | None]


@dataclass(frozen=True)
class FlowTestCase:
    id: str
    title: str
    question: str
    category: str
    severity: Severity
    remediation: str
    matcher: Matcher
    #: What the report says was found, in plain words. ``question`` is the
    #: test an assessor runs; a finding states the result, it does not ask.
    statement: str = ""
    #: Why the condition matters, for the report's Impact section.
    impact: str = ""
    nipper_issue: str | None = None
    scope_note: str = ""
    #: Exactly what the test case looked for, as ``service (proto/port)``.
    #: Published in the report: the list is the definition of the test, and
    #: without it a reader cannot tell whether their own concern was covered.
    definition: tuple[str, ...] = ()


def _shapes(values: list[str]):
    return [address_shape(value) for value in values]


def _service_shapes(values: list[str]) -> list[ServiceShape]:
    return [service_shape(value) for value in values] or [service_shape("any")]


def _any_address(values: list[str]) -> bool:
    """Unrestricted, including when the parser extracted no value at all.

    An empty dimension has not been shown to restrict anything, and every
    vendor writes the unrestricted case as one of the ``any`` tokens.
    """
    return not values or any(shape.is_any for shape in _shapes(values))


def _broad_networks(values: list[str]) -> list:
    broad = []
    for shape in _shapes(values):
        if shape.kind != "subnet" or shape.prefixlen is None:
            continue
        limit = IPV4_SEGMENT_PREFIX if ":" not in shape.label else IPV6_SEGMENT_PREFIX
        if shape.prefixlen < limit:
            broad.append(shape)
    return broad


def _ranges(values: list[str]) -> list:
    return [shape for shape in _shapes(values) if shape.kind == "range"]


#: A port span wider than this is a range, not a service. `TCP-1024-65535`
#: (64,512 ports) was reported as exposing db2, elasticsearch, memcached,
#: mongodb, ms-sql, mysql, oracle, RDP and VNC at once, and Windows RPC's
#: 49152-65535 as "db2 (tcp/50000)" on every domain-controller rule. The rule
#: does open those ports; what it did was open a range, and naming services
#: nobody configured misstates both the problem and the fix. Short spans stay
#: services: `21-25` is ftp, telnet and smtp, `5900-5906` is VNC.
WIDE_PORT_SPAN = 100

#: A range is reported as a finding of its own when it is this wide, or when it
#: includes a database, remote-desktop or clear-text port. A 241-port voice
#: range is not worth a medium finding; 1024-65535 is.
WIDE_RANGE_REPORT = 1000


def _protocol_fits(item, shape) -> bool:
    """A UDP service is not a TCP one: SYSLOG (udp/514) is not rsh (tcp/514)."""
    stated = shape.protocols & {"tcp", "udp", "sctp"}
    return not stated or item.protocol in stated


def wide_port_spans(policy: SecurityPolicy) -> list[tuple[str, str, int, int]]:
    """``(service, protocol, low, high)`` for every span wider than a service."""
    spans: list[tuple[str, str, int, int]] = []
    for shape in _service_shapes(policy.services):
        if shape.is_any or shape.permits_every_protocol or shape.is_icmp_only:
            continue
        protocol = "/".join(sorted(shape.protocols & {"tcp", "udp", "sctp"})) or "tcp/udp"
        for low, high in shape.ports:
            if high - low + 1 > WIDE_PORT_SPAN and (shape.raw, protocol, low, high) not in spans:
                spans.append((shape.raw, protocol, low, high))
    return spans


def notable_services_in(spans: list[tuple[str, str, int, int]]) -> list[str]:
    """The database, remote-desktop and clear-text services a range includes."""
    found: list[str] = []
    for category in (DATABASE, REMOTE_DESKTOP, CLEAR_TEXT):
        for _, protocol, low, high in spans:
            for item in category.matching(low, high):
                if item.protocol in protocol.split("/") and item.label not in found:
                    found.append(item.label)
    return found


def category_match(policy: SecurityPolicy, category: ServiceCategory) -> _Match | None:
    """Which services on the rule fall into ``category``, and how it was shown.

    A rule whose service is ``any`` exposes every category, which is how Nipper
    reaches one finding per rule on all four service categories.  Reported here
    as ``implied`` so the reader can separate the rules that name the service
    from the far larger set that merely fails to exclude it -- the first list is
    where remediation starts.
    """
    named: list[str] = []
    ranged: list[str] = []
    ranges: list[str] = []
    unrestricted = False
    for shape in _service_shapes(policy.services):
        if shape.is_any or shape.permits_every_protocol:
            unrestricted = True
            continue
        if shape.is_icmp_only:
            continue  # an ICMP service belongs to the ICMP test case alone
        # Name what the rule exposes, not the port string the rule happens to
        # carry. "syslog (udp/514)" tells the reader something; the bare
        # "tcp/udp/514" they were already looking at does not.
        hit = set()
        for low, high in shape.ports:
            found = {item.label for item in category.matching(low, high) if _protocol_fits(item, shape)}
            if high - low + 1 > WIDE_PORT_SPAN:
                if found:
                    ranged.extend(found)
                    ranges.append(shape.raw)
            else:
                hit |= found
        # ``SMTP(S)`` names the encrypted variant; without a port to read, the
        # name is all there is, and it does not say clear text.
        secure_name = bool(shape.names & category.secure_markers)
        for token in sorted(shape.names & category.names) if not secure_name else ():
            # The object name is all the export gives when it never defined the
            # service, so there is no port to state alongside it.
            hit.add(token if token == shape.raw.strip().lower() else f"{token} (service {shape.raw})")
        if hit:
            named.extend(sorted(hit))
    if named:
        unique = sorted(set(named))
        shown = ", ".join(unique[:8])
        extra = f" and {len(unique) - 8} more" if len(unique) > 8 else ""
        # The port is what the export states; the protocol on it is inferred
        # from the port's registered use, so the sentence says the port.
        return _Match(f"Opens the standard port of {category.label}: {shown}{extra}", items=tuple(unique))
    if unrestricted:
        return _Match(
            f"Service is unrestricted, so {category.label} are permitted by implication",
            basis="implied",
        )
    if ranged:
        unique = sorted(set(ranged))
        return _Match(
            f"Port range {', '.join(sorted(set(ranges))[:3])} includes {category.label}: "
            f"{', '.join(unique[:8])}{f' and {len(unique) - 8} more' if len(unique) > 8 else ''}",
            basis="range",
            items=tuple(unique),
        )
    return None


def _first_detail(values: list[str], shapes: list, label: str) -> str:
    widest = max(shapes, key=lambda item: item.size)
    return f"{label} {widest.label} covers {widest.size} addresses"


def _any_source(policy: SecurityPolicy) -> _Match | None:
    if not _any_address(policy.sources):
        return None
    return _Match(f"Source is unrestricted; destination {', '.join(policy.destinations[:4]) or 'not extracted'}")


def _any_destination(policy: SecurityPolicy) -> _Match | None:
    if not _any_address(policy.destinations):
        return None
    return _Match(f"Destination is unrestricted; source {', '.join(policy.sources[:4]) or 'not extracted'}")


def _any_to_any(policy: SecurityPolicy) -> _Match | None:
    if not (_any_address(policy.sources) and _any_address(policy.destinations)):
        return None
    services = ", ".join(policy.services[:4]) or "not extracted"
    return _Match(f"Both address dimensions are unrestricted; only the service limits this rule: {services}")


def _permit_all(policy: SecurityPolicy) -> _Match | None:
    if not (_any_address(policy.sources) and _any_address(policy.destinations)):
        return None
    if not any(shape.is_any or shape.permits_every_protocol for shape in _service_shapes(policy.services)):
        return None
    return _Match("Source, destination and service are all unrestricted")


def _broad_source(policy: SecurityPolicy) -> _Match | None:
    if _any_address(policy.sources):
        return None  # reported by the any-source test case instead
    broad = _broad_networks(policy.sources)
    return _Match(_first_detail(policy.sources, broad, "Source")) if broad else None


def _broad_destination(policy: SecurityPolicy) -> _Match | None:
    if _any_address(policy.destinations):
        return None
    broad = _broad_networks(policy.destinations)
    return _Match(_first_detail(policy.destinations, broad, "Destination")) if broad else None


def _range_source(policy: SecurityPolicy) -> _Match | None:
    ranges = _ranges(policy.sources)
    return _Match(_first_detail(policy.sources, ranges, "Source range")) if ranges else None


def _range_destination(policy: SecurityPolicy) -> _Match | None:
    ranges = _ranges(policy.destinations)
    return _Match(_first_detail(policy.destinations, ranges, "Destination range")) if ranges else None


def _any_port(policy: SecurityPolicy) -> _Match | None:
    matched = [shape.raw for shape in _service_shapes(policy.services) if shape.is_any]
    return _Match(f"Service places no port restriction: {', '.join(sorted(set(matched))[:4])}") if matched else None


def _any_protocol(policy: SecurityPolicy) -> _Match | None:
    matched = [shape.raw for shape in _service_shapes(policy.services) if shape.permits_every_protocol]
    if not matched:
        return None
    return _Match(f"Service permits every IP protocol, including GRE and ESP: {', '.join(sorted(set(matched))[:4])}")


#: Ranges up to this many ports are a service's own paired ports (Wazuh
#: 1514-1515, Kafka 9092-9093, SIP 5060-5061, NetBIOS 137-139), not a wide
#: opening. Reporting them put every such rule in the "port range" finding.
NARROW_PORT_RANGE = 10


def _port_range(policy: SecurityPolicy) -> _Match | None:
    spans = []
    for shape in _service_shapes(policy.services):
        if shape.is_any:
            continue
        for low, high in shape.ports:
            if high - low + 1 > NARROW_PORT_RANGE:
                spans.append(f"{shape.raw} ({low}-{high}, {high - low + 1} ports)")
    return _Match(f"Service opens a port range: {', '.join(sorted(set(spans))[:4])}") if spans else None


def _icmp(policy: SecurityPolicy) -> _Match | None:
    explicit = [shape.raw for shape in _service_shapes(policy.services) if not shape.is_any and not shape.permits_every_protocol and shape.permits_icmp]
    if explicit:
        return _Match(f"Permits ICMP: {', '.join(sorted(set(explicit))[:4])}")
    if any(shape.is_any or shape.permits_every_protocol for shape in _service_shapes(policy.services)):
        return _Match("Service is unrestricted, so ICMP is permitted by implication", basis="implied")
    return None


def _logged_deny_all(policy: SecurityPolicy) -> bool:
    if policy.action == "allow" or policy.disabled or not policy.logging_enabled:
        return False
    return (
        _any_address(policy.sources)
        and _any_address(policy.destinations)
        and any(shape.is_any or shape.permits_every_protocol for shape in _service_shapes(policy.services))
    )


def _category_matcher(category: ServiceCategory) -> Matcher:
    def matcher(policy: SecurityPolicy) -> _Match | None:
        return category_match(policy, category)

    return matcher


TEST_CASES: tuple[FlowTestCase, ...] = (
    FlowTestCase(
        id="FRR-FLOW-001",
        title="Allow rule permits any source address",
        question="Does any enabled allow rule accept traffic from any source address?",
        statement="Firewall allow rules accept traffic from any source address, so anyone who can reach the firewall can use them.",
        impact="Any host, including untrusted or compromised systems, can reach the destinations these rules protect. This widens the attack surface and makes it easier for an attacker to probe and attack internal systems.",
        category="Address scope",
        severity=Severity.HIGH,
        remediation="Replace the unrestricted source with the specific hosts, groups or networks that need the access.",
        matcher=_any_source,
        nipper_issue="Filter Rules Allow From Any Source Address",
    ),
    FlowTestCase(
        id="FRR-FLOW-002",
        title="Allow rule permits any destination address",
        question="Does any enabled allow rule permit traffic to any destination address?",
        statement="Firewall allow rules permit traffic to any destination address instead of to named hosts or networks.",
        impact="Systems allowed through these rules can reach every network behind the firewall, not only the servers they need. An attacker who controls one of those systems can move to other parts of the network.",
        category="Address scope",
        severity=Severity.HIGH,
        remediation="Name the destination hosts or networks the rule is meant to reach.",
        matcher=_any_destination,
        nipper_issue="Filter Rules Allow To Any Destination Address",
    ),
    FlowTestCase(
        id="FRR-FLOW-003",
        title="Allow rule permits any source to any destination",
        question="Does any enabled allow rule leave both address dimensions unrestricted?",
        statement="Firewall allow rules leave both the source and the destination unrestricted (any to any).",
        impact="Only the service setting limits these rules, so they do not separate one network from another. An attacker can move freely between network zones on the permitted services.",
        category="Address scope",
        severity=Severity.HIGH,
        remediation="Restrict at least one address dimension; a rule limited only by service is not a segmentation control.",
        matcher=_any_to_any,
        nipper_issue="Filter Rules Allow Any IP",
    ),
    FlowTestCase(
        id="FRR-FLOW-004",
        title="Allow rule permits any source to any destination on any service",
        question="Does any enabled allow rule leave source, destination and service all unrestricted?",
        statement="Firewall allow rules permit any source to reach any destination on any service. These rules allow all traffic.",
        impact="These rules switch off the firewall for the traffic they match, and every rule below them has no effect. An attacker can reach any system on any port, which can lead to full network compromise.",
        category="Address scope",
        severity=Severity.CRITICAL,
        remediation="Remove the rule or replace it with the specific flows it was added for. An any/any/any allow defeats the rulebase below it.",
        matcher=_permit_all,
        nipper_issue="Filter Rules Allow From Any Source Address / To Any Destination Address",
        scope_note="The permit-all rule. Nipper reports the two address dimensions separately; this test case names the combination, which is the condition an assessor escalates.",
    ),
    FlowTestCase(
        id="FRR-FLOW-005",
        title="Allow rule permits a whole subnet as source",
        question=f"Does any enabled allow rule accept traffic from a network wider than a /{IPV4_SEGMENT_PREFIX}?",
        statement=f"Firewall allow rules accept traffic from whole networks larger than a /{IPV4_SEGMENT_PREFIX}, instead of from the specific hosts that need access.",
        impact="Every system in those large networks gets the access, not only the ones that need it. If any one of them is compromised, the attacker inherits the same access.",
        category="Address scope",
        severity=Severity.MEDIUM,
        remediation="Narrow the source to the hosts that need the access, or split the rule per segment.",
        matcher=_broad_source,
        nipper_issue="Filter Rules Allow From A Subnet",
        scope_note=f"Nipper reports every subnet, a /{IPV4_SEGMENT_PREFIX} included. This test case reports only blocks wider than a /{IPV4_SEGMENT_PREFIX} (/{IPV6_SEGMENT_PREFIX} for IPv6), so an ordinary segment does not bury the rule that opens a /12.",
    ),
    FlowTestCase(
        id="FRR-FLOW-006",
        title="Allow rule permits a whole subnet as destination",
        question=f"Does any enabled allow rule permit traffic to a network wider than a /{IPV4_SEGMENT_PREFIX}?",
        statement=f"Firewall allow rules permit traffic to whole networks larger than a /{IPV4_SEGMENT_PREFIX}, instead of to the specific hosts that need to be reached.",
        impact="Many more systems are reachable than the business need requires. An attacker can use these rules to scan and attack systems that were never meant to be exposed.",
        category="Address scope",
        severity=Severity.MEDIUM,
        remediation="Name the destination hosts, or split the rule per destination segment.",
        matcher=_broad_destination,
        nipper_issue="Filter Rules Allow To A Subnet",
        scope_note=f"Only blocks wider than a /{IPV4_SEGMENT_PREFIX} (/{IPV6_SEGMENT_PREFIX} for IPv6) are reported.",
    ),
    FlowTestCase(
        id="FRR-FLOW-007",
        title="Allow rule permits a network address range as source",
        question="Does any enabled allow rule accept traffic from an address range object?",
        statement="Firewall allow rules accept traffic from address ranges.",
        impact="Ranges often grow or outlive their purpose, so addresses that no longer need access may still have it. Reused or reassigned addresses in the range can gain unintended access.",
        category="Address scope",
        severity=Severity.LOW,
        remediation="Confirm every address in the range still requires the access, and shorten the range when it does not.",
        matcher=_range_source,
        nipper_issue="Filter Rules Allow From A Network Address Range",
    ),
    FlowTestCase(
        id="FRR-FLOW-008",
        title="Allow rule permits a network address range as destination",
        question="Does any enabled allow rule permit traffic to an address range object?",
        statement="Firewall allow rules permit traffic to address ranges.",
        impact="Ranges often cover more systems than intended, so hosts that should not be reachable may be exposed. New systems placed in the range become reachable without review.",
        category="Address scope",
        severity=Severity.LOW,
        remediation="Confirm every address in the range still needs to be reachable, and shorten the range when it does not.",
        matcher=_range_destination,
        nipper_issue="Filter Rules Allow To A Network Address Range",
    ),
    FlowTestCase(
        id="FRR-FLOW-009",
        # The control that reports the same condition per rule is named the
        # same way; one condition, one name, whichever half of the tool
        # reports it.
        title="Allow rule permits any service",
        question="Does any enabled allow rule place no port restriction on the traffic?",
        statement="Firewall allow rules permit traffic on any port instead of only the ports the application needs.",
        impact="Every service on the destination systems is reachable, including administrative, database and file-sharing services. This greatly increases the attack surface and the chance of unauthorised access.",
        category="Service scope",
        severity=Severity.HIGH,
        remediation="Replace the unrestricted service with the specific ports the application uses.",
        matcher=_any_port,
        nipper_issue="Filter Rules Allow To Any Port",
    ),
    FlowTestCase(
        id="FRR-FLOW-010",
        title="Allow rule permits any IP protocol",
        question="Does any enabled allow rule permit every IP protocol rather than a named transport?",
        statement="Firewall allow rules permit every IP protocol instead of a named protocol such as TCP or UDP.",
        impact="Protocols such as GRE and ESP, and any service on any port, pass through these rules. Attackers can use the extra protocols for tunnelling or to reach services that were never meant to be exposed.",
        category="Service scope",
        severity=Severity.HIGH,
        remediation="Set the service to the transport and ports required; an IP-layer service also carries GRE, ESP and every other protocol.",
        matcher=_any_protocol,
        nipper_issue="Filter Rules Allow Any Protocol",
    ),
    FlowTestCase(
        id="FRR-FLOW-011",
        title="Allow rule permits a port range",
        question="Does any enabled allow rule open a contiguous range of ports?",
        statement="Firewall allow rules open ranges of ports instead of individual ports.",
        impact="Services listening on any port in the range are reachable, including ones nobody meant to expose. Wide ranges also make it harder to see what the rule is really for.",
        category="Service scope",
        severity=Severity.MEDIUM,
        remediation="Confirm the whole range is required. Ephemeral ranges such as 49152-65535 rarely need to be opened inbound.",
        matcher=_port_range,
        nipper_issue="Filter Rules Allow To Port Range",
    ),
    FlowTestCase(
        id="FRR-FLOW-012",
        title="Allow rule permits ICMP",
        question="Does any enabled allow rule permit ICMP across the boundary?",
        statement="Firewall allow rules permit ICMP (ping and related messages) across network boundaries.",
        impact="Attackers can use ICMP to discover live hosts and map the network. In some cases it can also be used to tunnel data out of the network.",
        category="Service scope",
        severity=Severity.LOW,
        remediation="Limit ICMP to the types required for path MTU discovery and diagnostics, and to the hosts that need it.",
        matcher=_icmp,
        nipper_issue="Filter Rules Allow ICMP",
    ),
    FlowTestCase(
        id="FRR-FLOW-013",
        title="Allow rule exposes administrative services",
        question="Does any enabled allow rule permit remote-administration protocols across the boundary?",
        statement="Firewall allow rules permit remote-administration services, such as SSH, RDP, Telnet or SNMP, across network boundaries.",
        impact="Management interfaces are reachable from more places than necessary. An attacker can try to guess or reuse passwords, or exploit flaws in these services, to take control of servers and network devices.",
        category="Service exposure",
        severity=Severity.HIGH,
        remediation="Restrict administrative protocols to a management network and require a jump host.",
        matcher=_category_matcher(ADMINISTRATIVE),
        definition=tuple(ADMINISTRATIVE.definition),
        nipper_issue="Rules Allow Access To Administrative Services",
        scope_note=ADMINISTRATIVE.note,
    ),
    FlowTestCase(
        id="FRR-FLOW-014",
        title="Allow rule exposes clear-text services",
        question="Does any enabled allow rule permit protocols that carry credentials or payload unencrypted?",
        statement="Firewall allow rules permit services that send data and passwords unencrypted, such as Telnet, FTP, HTTP or LDAP.",
        impact="Anyone able to watch the network traffic can read the data and capture usernames and passwords. Captured credentials can then be used to access other systems.",
        category="Service exposure",
        severity=Severity.HIGH,
        remediation="Move the flow to the encrypted equivalent (SSH, HTTPS, SFTP, LDAPS) and remove the clear-text rule.",
        matcher=_category_matcher(CLEAR_TEXT),
        definition=tuple(CLEAR_TEXT.definition),
        nipper_issue="Rules Allow Access To Clear-Text Services",
        scope_note=CLEAR_TEXT.note,
    ),
    FlowTestCase(
        id="FRR-FLOW-015",
        title="Allow rule exposes potentially sensitive services",
        question="Does any enabled allow rule permit database, directory or file-sharing services across the boundary?",
        statement="Firewall allow rules permit database, directory and file-sharing services, such as SQL, LDAP, Kerberos and SMB, across network boundaries.",
        impact="These services hold or control access to sensitive data. Unrestricted access could lead to unauthorised data access, theft of credentials, information disclosure and attackers moving between network segments.",
        category="Service exposure",
        severity=Severity.HIGH,
        remediation="Confirm each flow is required, restrict it to named hosts, and front the service with an application tier where possible.",
        matcher=_category_matcher(SENSITIVE),
        definition=tuple(SENSITIVE.definition),
        nipper_issue="Rules Allow Access To Potentially Sensitive Services",
        scope_note=SENSITIVE.note,
    ),
    FlowTestCase(
        id="FRR-FLOW-016",
        title="Allow rule exposes potentially unnecessary services",
        question="Does any enabled allow rule permit legacy diagnostic or information services?",
        statement="Firewall allow rules permit old diagnostic or information services, such as echo, chargen, finger or RPC, that are rarely needed.",
        impact="These services leak information about the systems and have a history of security flaws. Some can be abused to flood the network or to reach other services.",
        category="Service exposure",
        severity=Severity.MEDIUM,
        remediation="Remove these services from the rule and disable them on the hosts behind it.",
        matcher=_category_matcher(UNNECESSARY),
        definition=tuple(UNNECESSARY.definition),
        nipper_issue="Rules Allow Access To Potentially Unnecessary Services",
        scope_note=UNNECESSARY.note,
    ),
)

#: Evaluated over the whole ordered rulebase rather than rule by rule.
RULEBASE_TEST_CASE = FlowTestCase(
    id="FRR-FLOW-017",
    title="Rule list ends with a logged deny-all",
    question="Does every rulebase terminate in an explicit deny-all rule that logs?",
    statement="The firewall rule list does not end with an explicit deny-all rule that logs dropped traffic.",
    impact="Traffic that no rule allows is still dropped, but no record is kept. Port scans and blocked attack attempts go unnoticed, and investigations after an incident have less evidence.",
    category="Rulebase structure",
    severity=Severity.MEDIUM,
    remediation="Add a final deny-all rule with logging enabled so that rejected traffic is recorded rather than dropped silently by the implicit default.",
    matcher=lambda policy: None,
    nipper_issue="Filter Rule List Does Not End With Drop All And Log",
)


def matched_test_cases(policy: SecurityPolicy) -> list[FlowTestCase]:
    """Every rule-scoped flow test case this one policy matches.

    Used to describe a disabled rule in a single finding, rather than letting
    it appear once under each condition it would trigger if re-enabled.
    """
    return [case for case in TEST_CASES if case.matcher(policy) is not None]


class FlowAssessmentBuilder:
    """Evaluate every network-flow test case against every review context."""

    def build(self, contexts: list[CommonFirewallModel]) -> FlowAssessmentSummary:
        results: list[FlowTestResult] = []
        evaluated_total = 0
        excluded_total = 0
        for context in contexts:
            allow_rules = [policy for policy in context.security_policies if policy.action == "allow"]
            candidates = [policy for policy in allow_rules if not policy.disabled]
            # Disabled rules are evaluated separately rather than skipped. They
            # cannot make a test case fail -- they permit no traffic -- but the
            # reader is told how many would match if the rule were re-enabled,
            # so the exclusion is disclosed instead of silent.
            dormant = [policy for policy in allow_rules if policy.disabled]
            evaluated_total += len(candidates)
            excluded_total += len(dormant)
            for test_case in TEST_CASES:
                results.append(self._evaluate(test_case, candidates, dormant, context))
            results.append(self._evaluate_rulebase(context))
        return FlowAssessmentSummary(
            results=results,
            status_counts=self._status_counts(results),
            evaluated_rule_count=evaluated_total,
            excluded_disabled_rule_count=excluded_total,
            test_case_count=len(TEST_CASES) + 1,
        )

    def _evaluate(
        self,
        test_case: FlowTestCase,
        candidates: list[SecurityPolicy],
        dormant: list[SecurityPolicy],
        context: CommonFirewallModel,
    ) -> FlowTestResult:
        explicit: list[FlowRuleReference] = []
        implied = 0
        for policy in candidates:
            match = test_case.matcher(policy)
            if match is None:
                continue
            # A wide port range does permit the service, which is what a test
            # case asks (and how Nipper counts it); its evidence says the
            # range is how. Only the rule-level controls, which state what a
            # rule was written for, keep ranges apart.
            if match.basis == "implied":
                implied += 1
                continue
            explicit.append(self._reference(policy, match))
        matched = len(explicit)
        disabled_matches = [
            self._reference(policy, match)
            for policy in dormant
            if (match := test_case.matcher(policy)) is not None
        ]
        if not candidates:
            status = "not_assessed"
            rationale = (
                "No enabled allow rule was extracted for this device, so the test case was not "
                "evaluated. Absence of a finding is not a pass."
            )
        elif matched or implied:
            status = "fail"
            rationale = self._fail_rationale(matched, implied, len(candidates))
        else:
            status = "pass"
            rationale = f"None of the {plural(len(candidates), 'enabled allow rule')} match this condition."
        if disabled_matches:
            # A dormant rule never flips the outcome to fail; it is appended to
            # the rationale so a pass is not read as "nothing to look at".
            rationale += (
                f" {plural(len(disabled_matches), 'disabled rule')} would match if re-enabled; "
                "they are reported under FRR-POLICY-019."
            )
        return FlowTestResult(
            id=test_case.id,
            title=test_case.title,
            question=test_case.question,
            statement=test_case.statement,
            impact=test_case.impact,
            nipper_issue=test_case.nipper_issue,
            category=test_case.category,
            severity=test_case.severity,
            status=status,
            device_name=context.device_name,
            context_name=context.context_name,
            evaluated_rules=len(candidates),
            matched_rules=matched,
            implied_rules=implied,
            matches=explicit[:MATCH_LIMIT],
            truncated_matches=max(0, matched - MATCH_LIMIT),
            disabled_matches=len(disabled_matches),
            disabled_rules=disabled_matches[:MATCH_LIMIT],
            rationale=rationale,
            remediation=test_case.remediation,
            scope_note=test_case.scope_note,
            definition=list(test_case.definition),
        )

    def _fail_rationale(self, matched: int, implied: int, total: int) -> str:
        # Written for the report reader: what was counted, in plain words.
        # "Directly" means the rule names the service or address; the other
        # rules permit it only because they allow every service, and are
        # fixed by restricting that.
        def share(count: int) -> str:
            if count == total:
                return "The only enabled allow rule" if total == 1 else f"All {total} enabled allow rules"
            return f"{count} of the {total} enabled allow {count_noun(total, 'rule')}"

        def verb(count: int, one: str, many: str) -> str:
            return one if count == 1 else many

        if matched and implied:
            return (
                f"{share(matched)} {verb(matched, 'permits', 'permit')} this directly and "
                f"{verb(matched, 'is', 'are')} listed below; fix {verb(matched, 'it', 'these')} first. "
                f"{verb(implied, 'One more rule', f'Another {implied} rules')} {verb(implied, 'allows', 'allow')} any service, "
                f"so {verb(implied, 'it permits', 'they permit')} this too."
            )
        if matched:
            return (
                f"{share(matched)} {verb(matched, 'permits', 'permit')} this and "
                f"{verb(matched, 'is', 'are')} listed below."
            )
        return (
            f"No rule permits this directly, but {share(implied)[0].lower() + share(implied)[1:]} {verb(implied, 'allows', 'allow')} any "
            f"service, so {verb(implied, 'it permits', 'they permit')} this too. Restricting "
            f"{verb(implied, 'that rule', 'those rules')} to the ports needed fixes this."
        )

    def _evaluate_rulebase(self, context: CommonFirewallModel) -> FlowTestResult:
        test_case = RULEBASE_TEST_CASE
        policies = context.security_policies
        if not policies:
            return FlowTestResult(
                id=test_case.id,
                title=test_case.title,
                question=test_case.question,
                statement=test_case.statement,
                impact=test_case.impact,
                nipper_issue=test_case.nipper_issue,
                category=test_case.category,
                severity=test_case.severity,
                status="not_assessed",
                device_name=context.device_name,
                context_name=context.context_name,
                rationale="No rulebase was extracted for this device, so the terminator could not be read.",
                remediation=test_case.remediation,
            )
        rulebases: dict[str, list[SecurityPolicy]] = {}
        declared = [policy for policy in policies if not policy.rulebase_derived]
        for policy in declared or policies:
            rulebases.setdefault(policy.rulebase_name or "default", []).append(policy)
        failures: list[FlowRuleReference] = []
        for name, group in rulebases.items():
            ordered = sorted(group, key=lambda item: item.order_key())
            last = ordered[-1]
            if _logged_deny_all(last):
                continue
            failures.append(
                FlowRuleReference(
                    policy_id=last.id,
                    policy_name=last.name,
                    sequence=last.sequence,
                    position=last.position,
                    rulebase_name=name,
                    action=last.action,
                    raw_rule_line=last.raw,
                    detail=(
                        f"Rulebase '{name}' ends with '{last.name}' (action {last.action}, "
                        f"logging {'on' if last.logging_enabled else 'off'})"
                    ),
                )
            )
        status = "fail" if failures else "pass"
        rationale = (
            f"{len(failures)} of {len(rulebases)} {count_noun(len(rulebases), 'rulebase')} do not end with a logged deny-all."
            if failures
            else f"All {len(rulebases)} {count_noun(len(rulebases), 'rulebase')} end with an explicit deny-all that logs."
        )
        return FlowTestResult(
            id=test_case.id,
            title=test_case.title,
            question=test_case.question,
            statement=test_case.statement,
            impact=test_case.impact,
            nipper_issue=test_case.nipper_issue,
            category=test_case.category,
            severity=test_case.severity,
            status=status,
            device_name=context.device_name,
            context_name=context.context_name,
            evaluated_rules=len(policies),
            matched_rules=len(failures),
            matches=failures[:MATCH_LIMIT],
            truncated_matches=max(0, len(failures) - MATCH_LIMIT),
            rationale=rationale,
            remediation=test_case.remediation,
        )

    def _reference(self, policy: SecurityPolicy, match: _Match) -> FlowRuleReference:
        return FlowRuleReference(
            policy_id=policy.id,
            policy_name=policy.name,
            sequence=policy.sequence,
            position=policy.position,
            rulebase_name=policy.rulebase_name,
            action=policy.action,
            detail=match.detail,
            basis=match.basis,
            raw_rule_line=policy.raw,
        )

    def _status_counts(self, results: list[FlowTestResult]) -> dict[str, int]:
        counts = {"fail": 0, "pass": 0, "not_assessed": 0}
        for result in results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return counts
