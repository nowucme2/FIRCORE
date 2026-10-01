"""What the firewall does with one packet, read from the exported configuration.

The question a reviewer and a client both ask is "can A reach B?", and the
answer on a device is a packet trace (``packet-tracer`` on an ASA, ``test
security-policy-match`` on PAN-OS). This answers it from the export:

1. **In and out** -- the interface and zone the packet arrives on and leaves
   by, from connected networks and the routing table;
2. **The rule** -- the first enabled rule, in evaluation order, whose zones,
   addresses and service all match. Rules are matched with the same value
   comparison the shadowing analysis uses, on the rules with their objects
   expanded, so the two can never disagree;
3. **What order hides** -- later rules that also match and so are never used
   for this packet, and earlier rules that match only for some users,
   applications or times;
4. **NAT** -- a translation whose source and destination cover the packet;
5. **The verdict** -- allowed, denied, not matched by any rule, or "depends"
   when an address the rule names could not be resolved from the export.

It is a trace of the configuration, not of the device: live sessions, dynamic
routes and anything the export does not contain are outside it, and the result
says so.
"""

from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict
from datetime import datetime

from pydantic import BaseModel, Field

from frr.application.finding_identity import finding_policy_id
from frr.application.flow_semantics import (
    display_value,
    is_negated,
    negated_target,
    plausible_range,
)
from frr.application.object_expansion import ObjectExpansionEngine
from frr.application.policy_conflict_engine import PolicyConflictEngine, PreparedValue
from frr.application.rule_positions import (
    assign_positions,
    describe_schedule,
    is_always,
    is_never,
    rule_ref,
    schedule_end,
)
from frr.domain.common_model import CommonFirewallModel, Interface, SecurityPolicy
from frr.domain.findings import ReviewResult


class TraceHop(BaseModel):
    interface: str | None = None
    zone: str | None = None
    #: How the side was placed: "connected network 10.0.0.0/24", "route …".
    basis: str = ""


class TraceRule(BaseModel):
    policy_id: str
    name: str
    sequence: int | None = None
    #: Place in evaluation order -- what "#N" means; ``sequence`` is the export's id.
    position: int | None = None
    action: str
    rulebase: str | None = None
    source_zones: list[str] = Field(default_factory=list)
    destination_zones: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    logging: bool | None = None
    #: Why a conditional or uncertain rule did not settle the packet.
    condition: str = ""
    finding_ids: list[str] = Field(default_factory=list)


class TraceNat(BaseModel):
    name: str
    kind: str  # source | destination | both | none
    translated_source: str | None = None
    translated_destination: str | None = None
    linked_rule: str | None = None


class TraceResult(BaseModel):
    context: str
    source: str
    destination: str
    service: str
    verdict: str  # allowed | denied | no-match | depends | invalid
    summary: str
    ingress: TraceHop = Field(default_factory=TraceHop)
    egress: TraceHop = Field(default_factory=TraceHop)
    matched: TraceRule | None = None
    rules_checked: int = 0
    #: Earlier rules that match only for certain users/applications/times, or
    #: name an address the export does not resolve.
    conditional: list[TraceRule] = Field(default_factory=list)
    #: Later rules that also match this packet, so are never reached for it.
    never_reached: list[TraceRule] = Field(default_factory=list)
    nat: TraceNat | None = None
    notes: list[str] = Field(default_factory=list)
    contexts: list[str] = Field(default_factory=list)


_ANY = {"", "any", "all", "0.0.0.0/0", "::/0"}
_LIMIT = 10


def _address_networks(value: str) -> list | None:
    """Every network one address value covers; ``None`` when it cannot be read.

    Reads what the shared value parser does not: ``a-b`` ranges (including the
    ``10.1.1.5-9`` short form), comma-separated lists and ``address mask``.
    """
    networks = []
    for part in re.split(r"\s*,\s*", value.strip()):
        if not part:
            continue
        range_match = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){0,3})", part)
        if range_match:
            start, end = range_match.groups()
            if end.count(".") < 3:
                end = ".".join(start.split(".")[: 4 - (end.count(".") + 1)] + end.split("."))
            try:
                first, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
                if not plausible_range(first, last):
                    return None  # a VIP named after the addresses it maps
                networks.extend(ipaddress.summarize_address_range(first, last))
                continue
            except ValueError:
                return None
        network = _network(part)
        if network is None:
            return None
        networks.append(network)
    return networks or None


def _network(text: str | None):
    value = str(text or "").strip()
    parts = value.split()
    if len(parts) == 2:
        value = f"{parts[0]}/{parts[1]}"
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class PacketTracer:
    #: Expanded models are costly on large rulebases; a trace session asks
    #: several questions of the same review.
    _cache: OrderedDict[str, tuple[CommonFirewallModel, CommonFirewallModel]] = OrderedDict()

    def __init__(self) -> None:
        self._engine = PolicyConflictEngine.__new__(PolicyConflictEngine)
        self._engine._overlap_cache = {}
        self._engine._covers_cache = {}

    # ----- public ---------------------------------------------------------

    def trace(
        self,
        result: ReviewResult,
        source: str,
        destination: str,
        protocol: str = "tcp",
        port: int | None = None,
        context_name: str | None = None,
    ) -> TraceResult:
        contexts = result.inventory_contexts or [result.inventory]
        with_rules = [c for c in contexts if c.security_policies]
        names = [c.context_name or c.device_name or "default" for c in with_rules]
        protocol = (protocol or "any").lower()
        service_text = self._service_text(protocol, port)
        try:
            src_ip = ipaddress.ip_address(source.strip())
            dst_ip = ipaddress.ip_address(destination.strip())
        except ValueError:
            return TraceResult(
                context="", source=source, destination=destination, service=service_text,
                verdict="invalid", summary="Enter a single IP address for both source and destination.",
                contexts=names,
            )
        if not with_rules:
            return TraceResult(
                context="", source=source, destination=destination, service=service_text,
                verdict="no-match", summary="The export contains no firewall rules to trace against.",
                contexts=names,
            )
        for item in contexts:
            if any(policy.position is None for policy in item.security_policies):
                assign_positions(item)
        interfaces = self._interfaces_by_context(contexts)
        context = self._pick_context(with_rules, interfaces, src_ip, dst_ip, context_name)
        name = context.context_name or context.device_name or "default"
        expanded = self._expanded(context)
        own_interfaces = interfaces.get((context.context_name or "").lower(), [])

        ingress = self._place(src_ip, own_interfaces, context, reverse=True)
        egress = self._place(dst_ip, own_interfaces, context, reverse=False)
        trace = TraceResult(
            context=name, source=str(src_ip), destination=str(dst_ip), service=service_text,
            verdict="no-match", summary="", ingress=ingress, egress=egress, contexts=names,
        )

        packet_src = PreparedValue(f"{src_ip}/{src_ip.max_prefixlen}", "address")
        packet_dst = PreparedValue(f"{dst_ip}/{dst_ip.max_prefixlen}", "address")
        packet_svc = PreparedValue(service_text if protocol != "any" else "any", "service")
        findings = self._findings_by_policy(result, context)

        ordered = sorted(
            (p for p in expanded.security_policies if not p.disabled and p.enforced),
            key=lambda p: p.order_key(),
        )
        schedules = {item.name: item for item in context.schedules}
        inactive: list[str] = []
        now = datetime.now()
        for policy in ordered:
            if not self._zones_match(policy, ingress, egress):
                continue
            # A rule whose schedule has ended, or that runs on FortiOS's
            # "none" schedule, matches nothing; it is not a candidate.
            end = schedule_end(schedules.get(policy.schedule or ""))
            if is_never(policy.schedule, schedules) or (end is not None and end < now):
                inactive.append(f"{policy.name} ({describe_schedule(policy.schedule, schedules, now)})")
                continue
            trace.rules_checked += 1
            sides = [
                self._side(policy.sources, packet_src, "address"),
                self._side(policy.destinations, packet_dst, "address"),
                self._side(policy.services, packet_svc, "service"),
            ]
            states = {state for state, _ in sides}
            if "no" in states:
                continue
            rule = self._rule(policy, context, findings)
            conditions = self._conditions(policy, schedules)
            if "unknown" in states or conditions:
                # Only a rule that could come first matters: once a rule has
                # matched for certain, later uncertain ones never apply.
                if trace.matched is None and len(trace.conditional) < _LIMIT:
                    rule.condition = conditions or next(reason for state, reason in sides if state == "unknown")
                    trace.conditional.append(rule)
                continue
            if trace.matched is None:
                trace.matched = rule
            elif len(trace.never_reached) < _LIMIT:
                trace.never_reached.append(rule)

        trace.nat = self._nat(context, src_ip, dst_ip, trace.matched)
        trace.verdict, trace.summary = self._verdict(trace)
        trace.notes = self._notes(trace, context)
        if inactive:
            trace.notes.append(
                f"{len(inactive)} rule(s) with fitting zones were skipped because their schedule has ended or never runs: "
                + ", ".join(inactive[:4]) + (f" and {len(inactive) - 4} more." if len(inactive) > 4 else ".")
            )
        return trace

    # ----- where the packet enters and leaves --------------------------------

    @staticmethod
    def _interfaces_by_context(contexts: list[CommonFirewallModel]) -> dict[str, list[Interface]]:
        """Interfaces per context; FortiOS lists them globally and assigns each by name."""
        names = {(c.context_name or "").lower() for c in contexts}
        grouped: dict[str, list[Interface]] = {}
        for context in contexts:
            own = (context.context_name or "").lower()
            for interface in context.interfaces:
                zone = (interface.zone or "").lower()
                owner = zone if zone in names and zone != own else own
                grouped.setdefault(owner, []).append(interface)
        return grouped

    def _pick_context(self, contexts, interfaces, src_ip, dst_ip, wanted):
        if wanted:
            for context in contexts:
                if (context.context_name or context.device_name or "default") == wanted:
                    return context
        for context in contexts:
            for interface in interfaces.get((context.context_name or "").lower(), []):
                for prefix in interface.network_prefixes:
                    network = _network(prefix)
                    if network and network.prefixlen and (src_ip in network or dst_ip in network):
                        return context
        return contexts[0]

    def _place(self, ip, interfaces: list[Interface], context: CommonFirewallModel, reverse: bool) -> TraceHop:
        best: tuple[int, Interface, str] | None = None
        for interface in interfaces:
            for prefix in interface.network_prefixes:
                network = _network(prefix)
                if network is None or not network.prefixlen or ip.version != network.version or ip not in network:
                    continue
                if best is None or network.prefixlen > best[0]:
                    best = (network.prefixlen, interface, str(network))
        if best:
            interface = best[1]
            return TraceHop(interface=interface.name, zone=self._zone(interface, context), basis=f"connected network {best[2]}")
        route_best = None
        for route in context.routes:
            network = _network(route.destination) if str(route.destination).lower() != "default" else _network("0.0.0.0/0")
            if network is None or ip.version != network.version or ip not in network:
                continue
            if route_best is None or network.prefixlen > route_best[0]:
                route_best = (network.prefixlen, route, str(network))
        if route_best:
            route = route_best[1]
            interface_name = route.interface
            if not interface_name and route.gateway:
                gateway = ipaddress.ip_address(str(route.gateway).split()[0]) if self._is_ip(route.gateway) else None
                for interface in interfaces:
                    if gateway and any(
                        (n := _network(p)) and n.prefixlen and gateway.version == n.version and gateway in n
                        for p in interface.network_prefixes
                    ):
                        interface_name = interface.name
                        break
            interface = next((i for i in interfaces if i.name == interface_name), None)
            via = f" via {route.gateway}" if route.gateway else ""
            label = "default route" if route_best[0] == 0 else f"route {route_best[2]}"
            return TraceHop(
                interface=interface_name,
                zone=self._zone(interface, context) if interface else None,
                basis=f"{label}{via}" + (" (the path back to the source)" if reverse else ""),
            )
        if ip.is_global:
            wan = next((z.name for z in context.zone_details if (z.zone_type or "").upper() == "WAN"), None)
            if wan:
                return TraceHop(zone=wan, basis=f"public address, placed on the internet-facing zone {wan} (the export has no default route)")
        return TraceHop(basis="not placed: no connected network or route in the export covers this address")

    @staticmethod
    def _is_ip(value) -> bool:
        try:
            ipaddress.ip_address(str(value).split()[0])
            return True
        except (ValueError, IndexError):
            return False

    @staticmethod
    def _zone(interface: Interface | None, context: CommonFirewallModel) -> str | None:
        if interface is None:
            return None
        zone = interface.zone
        # FortiOS writes the VDOM into the zone field; that is not a zone.
        if zone and zone.lower() == (context.context_name or "").lower():
            return None
        return zone

    @staticmethod
    def _zones_match(policy: SecurityPolicy, ingress: TraceHop, egress: TraceHop) -> bool:
        def fits(zones: list[str], hop: TraceHop) -> bool:
            wanted = {z.lower() for z in zones if z}
            if not wanted or wanted & _ANY:
                return True
            names = {v.lower() for v in (hop.zone, hop.interface) if v}
            # A side the export cannot place is not ruled out.
            return not names or bool(wanted & names)

        return fits(policy.source_zones, ingress) and fits(policy.destination_zones, egress)

    # ----- matching -------------------------------------------------------------

    def _side(self, values: list[str], packet: PreparedValue, kind: str) -> tuple[str, str]:
        """``yes``, ``no`` or ``unknown`` for one side of a rule, and why unknown."""
        values = values or ["any"]
        unknown = ""
        positive = [v for v in values if not is_negated(v)]
        negated = [negated_target(v) for v in values if is_negated(v)]
        for value in negated:
            prepared = PreparedValue(value, kind)
            if self._engine._covers(prepared, packet, kind):
                return "no", ""
            if kind == "address" and prepared.network is None:
                networks = _address_networks(value) or []
                ip = packet.network.network_address
                if any(n.version == ip.version and ip in n for n in networks):
                    return "no", ""
        if not positive:
            return "yes", ""
        for value in positive:
            prepared = PreparedValue(value, kind)
            if prepared.is_any or self._engine._covers(prepared, packet, kind):
                return "yes", ""
            if kind == "address" and prepared.network is None:
                networks = _address_networks(value)
                if networks is not None:
                    ip = packet.network.network_address
                    if any(n.version == ip.version and ip in n for n in networks):
                        return "yes", ""
                    continue
            # Only a part no parser could read leaves the answer open; a list
            # or range that was read and does not hold the packet is a "no".
            unresolved = bool(prepared.names) and not (kind == "address" and _address_networks(value) is not None)
            if unresolved and not unknown:
                text = value.strip() if "," not in value else ", ".join(sorted(prepared.names))
                if kind == "address" and re.fullmatch(r"(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", text) and re.search(r"[A-Za-z]", text):
                    unknown = f"names the domain name {text}; whether it matches depends on what that name resolves to"
                else:
                    unknown = f"names “{text}”, which the export does not resolve to an address or port"
        return ("unknown", unknown) if unknown else ("no", "")

    @staticmethod
    def _conditions(policy: SecurityPolicy, schedules: dict | None = None) -> str:
        parts = []
        if policy.matched_identities:
            parts.append(f"only for users/groups {', '.join(policy.matched_identities[:3])}")
        if policy.applications:
            parts.append(f"only for applications {', '.join(policy.applications[:3])}")
        if not is_always(policy.schedule):
            parts.append(f"only during {describe_schedule(policy.schedule, schedules or {})}")
        return "; ".join(parts)

    @staticmethod
    def _service_text(protocol: str, port: int | None) -> str:
        if protocol in {"icmp", "any", "ip"}:
            return protocol if protocol != "ip" else "any"
        return f"{protocol}/{port}" if port else f"{protocol}"

    def _expanded(self, context: CommonFirewallModel) -> CommonFirewallModel:
        # Keyed on the object, and the object is kept with its entry: an id
        # alone can be reused once the model is freed, which handed one review
        # another review's expanded rules.
        key = f"{context.raw_config_hash}:{context.context_name}:{id(context)}"
        cached = self._cache.get(key)
        if cached is None or cached[0] is not context:
            try:
                expanded = ObjectExpansionEngine().expanded_model(context)
            except Exception:
                expanded = context
            cached = (context, expanded)
            self._cache[key] = cached
            while len(self._cache) > 6:
                self._cache.popitem(last=False)
        return cached[1]

    def _rule(self, policy: SecurityPolicy, context: CommonFirewallModel, findings: dict[str, list[str]]) -> TraceRule:
        original = next((p for p in context.security_policies if p.id == policy.id), policy)
        return TraceRule(
            policy_id=policy.id,
            name=policy.name,
            sequence=policy.sequence,
            position=original.position if original.position is not None else policy.position,
            action=policy.action,
            rulebase=policy.rulebase_name,
            source_zones=list(original.source_zones),
            destination_zones=list(original.destination_zones),
            sources=[display_value(v) for v in original.sources] or ["any"],
            destinations=[display_value(v) for v in original.destinations] or ["any"],
            services=[display_value(v) for v in original.services] or ["any"],
            logging=policy.logging_enabled if policy.logging_observable else None,
            finding_ids=findings.get(policy.id, [])[:6],
        )

    @staticmethod
    def _findings_by_policy(result: ReviewResult, context: CommonFirewallModel) -> dict[str, list[str]]:
        ids = {p.id for p in context.security_policies}
        found: dict[str, list[str]] = {}
        own = (context.context_name or "").lower()
        for finding in result.findings:
            if finding.assessment_status == "informational":
                continue
            if finding.context_name and finding.context_name.lower() != own:
                continue
            policy_id = finding_policy_id(finding.id, ids)
            if policy_id is not None:
                found.setdefault(policy_id, []).append(finding.id)
        return found

    # ----- NAT --------------------------------------------------------------------

    def _nat(self, context: CommonFirewallModel, src_ip, dst_ip, matched: TraceRule | None) -> TraceNat | None:
        objects = {o.name: o.value for o in context.address_objects}
        groups = {g.name: g.members for g in context.object_groups}

        def resolve(name: str | None, depth: int = 0) -> list[str]:
            if not name or name.lower() in _ANY:
                return ["any"]
            if "," in name:
                return [value for part in name.split(",") for value in resolve(part.strip(), depth)]
            if name in objects:
                return [objects[name]]
            if name in groups and depth < 5:
                return [value for member in groups[name] for value in resolve(member, depth + 1)]
            return [name]

        def covers(name, ip) -> bool:
            for value in resolve(name):
                prepared = PreparedValue(value, "address")
                if prepared.is_any:
                    return True
                networks = [prepared.network] if prepared.network is not None else (_address_networks(value) or [])
                if any(n.version == ip.version and ip in n for n in networks):
                    return True
            return False

        for nat in context.nat_policies:
            if not (nat.translated_source or nat.translated_destination):
                continue
            linked = (nat.linked_policy_name or "").strip()
            if linked.lower() in {"", "none"}:
                linked = ""
            if linked:
                # Tied to a firewall rule by name (Sophos): it applies when that
                # rule is the one that matched.
                applies = matched is not None and matched.name == linked
            elif not nat.source and not nat.destination:
                continue  # states no match criteria; cannot be placed on a packet
            else:
                applies = covers(nat.source, src_ip) and covers(nat.destination, dst_ip)
            nat_linked = linked or None
            if applies:
                kind = "both" if nat.translated_source and nat.translated_destination else (
                    "source" if nat.translated_source else "destination"
                )

                def show(value):
                    if not value:
                        return None
                    resolved = resolve(value)
                    return value if resolved == [value] else f"{value} ({', '.join(resolved[:3])})"

                return TraceNat(
                    name=nat.name, kind=kind,
                    translated_source=show(nat.translated_source),
                    translated_destination=show(nat.translated_destination),
                    linked_rule=nat_linked,
                )
        return None

    # ----- the answer -----------------------------------------------------------------

    @staticmethod
    def _verdict(trace: TraceResult) -> tuple[str, str]:
        rule = trace.matched
        if rule is None:
            if trace.conditional:
                allowing = [c for c in trace.conditional if c.action.lower() in {"allow", "accept", "permit", "pass"}]
                by_user = [c for c in allowing if c.condition.startswith("only for users")]
                if by_user:
                    groups = sorted({g.strip() for c in by_user for g in c.condition.split("groups", 1)[1].split(";")[0].split(",")})
                    return "depends", (
                        f"Allowed only for signed-in users in {', '.join(groups[:4])} "
                        f"(rule “{by_user[0].name}”{'' if len(by_user) == 1 else f' and {len(by_user) - 1} more'}). "
                        "For anyone else no rule matches for certain, so the default action — normally drop — applies."
                    )
                return "depends", (
                    "Most likely dropped: no rule matches for certain, so the default action applies — unless one of "
                    f"the {len(trace.conditional)} rule(s) under “Also check” matches (they name domain names, "
                    "unresolved objects or conditions)."
                )
            return "no-match", (
                f"No rule matches this traffic ({trace.rules_checked} rule(s) with fitting zones checked). "
                "It falls to the firewall’s default action, which is normally to drop it."
            )
        number = rule_ref(rule.position, rule.sequence)
        where = f" {number}" if number else ""
        allowed = rule.action.lower() in {"allow", "accept", "permit", "pass"}
        verdict = "allowed" if allowed else "denied"
        text = f"{'Allowed' if allowed else 'Denied'} by rule “{rule.name}”{where}"
        if trace.conditional:
            text += f". {len(trace.conditional)} earlier rule(s) might match first — see “Also check”"
        return verdict, text + "."

    @staticmethod
    def _notes(trace: TraceResult, context: CommonFirewallModel) -> list[str]:
        notes = ["Traced from the exported configuration: live sessions, dynamic routing and anything not in the export are not included."]
        if not trace.ingress.interface and not trace.ingress.zone:
            notes.append("The source address is not on a network or route the export shows; zone-specific rules were not excluded.")
        if not trace.egress.interface and not trace.egress.zone:
            notes.append("The destination address is not on a network or route the export shows; zone-specific rules were not excluded.")
        if trace.nat and trace.nat.translated_destination:
            notes.append("A destination NAT applies. Rules on some platforms match the translated address instead; check the rule names the published server.")
        return notes
