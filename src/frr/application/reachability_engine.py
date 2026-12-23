import ipaddress
from bisect import bisect_right
from functools import lru_cache

from frr.application.object_expansion import ObjectExpansionEngine
from frr.application.rule_catalog import RuleCatalog
from frr.application.rule_positions import inactive_policy_ids
from frr.application.text import plural
from frr.domain.common_model import CommonFirewallModel, Interface, NatPolicy, Route
from frr.domain.findings import (
    Evidence,
    Finding,
    ReachabilityEvidence,
    ReachabilityPath,
    ReachabilitySummary,
)


@lru_cache(maxsize=100_000)
def _network_of(value: str):
    """Parse an address once, however many rules name it.

    Profiling a real 8,842-rule ASA showed ``ipaddress.ip_network`` called five
    million times in a single reachability pass -- 217 of 288 seconds -- because
    every NAT comparison re-parsed both strings.  Rules reuse the same handful
    of endpoints, so the parse is cached rather than repeated.
    """
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class _NatIndex:
    """One side of a NAT table, indexed for "which translations touch this endpoint".

    The same answer as testing every NAT record with ``_value_matches`` -- equal
    text, or overlapping networks, on the original or the translated address --
    found through a name lookup and a sorted range list instead of a scan of
    the whole table per endpoint (10.7 million comparisons on a 1,895-rule
    export). Matches come back in table order.
    """

    def __init__(self, nat_policies, side: str, skip_identity: bool = False) -> None:
        # A record that translates neither address performs no translation, so
        # it cannot be one of two competing for an endpoint. A SonicWall writes
        # one such row per management service, each matching ``any`` source,
        # and 13 of them made every rule on the device ambiguous.
        self.records = [nat for nat in nat_policies if nat.translated_source or nat.translated_destination]
        self.by_text: dict[str, set[int]] = {}
        ranges: dict[int, list[tuple[int, int, int]]] = {4: [], 6: []}
        for position, nat in enumerate(self.records):
            original = nat.source if side == "source" else nat.destination
            translated = nat.translated_source if side == "source" else nat.translated_destination
            # An identity mapping (ASA twice NAT ``source static any any
            # destination static PUB REAL``) leaves this side untouched. Indexing
            # it made every ``any``-source rule match all 14 such NATs on a
            # perimeter FTD and read as "two NAT rules compete".
            if skip_identity and original and translated and original.lower() == translated.lower():
                continue
            for text in (original, translated):
                if not text:
                    continue
                self.by_text.setdefault(text.lower(), set()).add(position)
                network = _network_of(text)
                if network is not None:
                    ranges[network.version].append(
                        (int(network.network_address), int(network.broadcast_address), position)
                    )
        self.ranges = {version: sorted(items) for version, items in ranges.items()}
        self.starts = {version: [item[0] for item in items] for version, items in self.ranges.items()}

    def matching(self, value: str) -> list:
        found = set(self.by_text.get(value.lower(), ()))
        network = _network_of(value)
        if network is not None:
            low, high = int(network.network_address), int(network.broadcast_address)
            items = self.ranges[network.version]
            for _start, end, position in items[: bisect_right(self.starts[network.version], high)]:
                if end >= low:
                    found.add(position)
        return [self.records[position] for position in sorted(found)]


class ReachabilityEngine:
    def __init__(self, expansion_engine: ObjectExpansionEngine | None = None, catalog: RuleCatalog | None = None) -> None:
        self.expansion_engine = expansion_engine or ObjectExpansionEngine()
        self.catalog = catalog or RuleCatalog.load()

    #: Rules per context above which per-rule path tracing is not attempted.
    #: Each path expands every endpoint of the rule and correlates it against
    #: NAT and the routing table; a real 8,842-rule ASA does not return, and
    #: 8,842 individual reachability paths would not be a usable artefact even
    #: if it did.
    MAX_POLICIES = 2000

    def build(self, contexts: list[CommonFirewallModel]) -> ReachabilitySummary:
        paths = []
        not_analysed: list[str] = []
        matched_nat: set[str] = set()
        all_nat = {nat.id for model in contexts for nat in model.nat_policies}
        for model in contexts:
            active = [item for item in model.security_policies if not item.disabled]
            if len(active) > self.MAX_POLICIES:
                not_analysed.append(
                    f"{model.context_name or model.device_name or 'device'}: {len(active)} rules "
                    f"exceeds the {self.MAX_POLICIES}-rule limit for per-rule path tracing, so "
                    "NAT and route reachability were not traced for this rulebase"
                )
                continue
            inactive = inactive_policy_ids(model)
            for policy in model.security_policies:
                # A disabled rule delivers nothing, so building a reachability
                # path for it asserts traffic arrives over a rule that is off.
                # Nor does one whose schedule has ended.
                if policy.disabled or policy.id in inactive:
                    continue
                path, nat_ids = self._path(model, policy)
                paths.append(path)
                matched_nat.update(nat_ids)
        # A vendor that states which rule a translation belongs to has already
        # answered the orphan question; address correlation is the fallback.
        policy_names = {
            policy.name.strip().lower() for model in contexts for policy in model.security_policies
        }
        for model in contexts:
            # A rule that names the translation itself -- a FortiGate rule
            # whose destination is the virtual IP -- is the rule it belongs to.
            named = {
                str(value).strip().strip('"').lower()
                for policy in model.security_policies
                if not policy.disabled
                for value in [*policy.sources, *policy.destinations]
            }
            for nat in model.nat_policies:
                linked = (nat.linked_policy_name or "").strip().lower()
                if (linked and linked in policy_names) or (nat.name and nat.name.strip().lower() in named):
                    matched_nat.add(nat.id)
        counts = {status: len([path for path in paths if path.status == status]) for status in ("confirmed", "partial", "unresolved")}
        return ReachabilitySummary(
            paths=paths,
            status_counts=counts,
            orphan_nat_policy_ids=sorted(all_nat - matched_nat),
            ambiguous_nat_path_count=len([path for path in paths if any("Multiple NAT" in gap for gap in path.gaps)]),
            not_analysed=not_analysed,
        )

    def findings(self, summary: ReachabilitySummary) -> list[Finding]:
        findings = []
        for path in summary.paths:
            if any("Multiple NAT" in gap for gap in path.gaps):
                findings.append(self._finding("FRR-NAT-002", path.id, path.policy_name, path))
            if path.action.lower() in {"allow", "permit", "accept"} and any(
                "No connected or static route" in gap for gap in path.gaps
            ):
                findings.append(self._finding("FRR-REACH-001", path.id, path.policy_name, path))
        # One entry for the whole set: a finding per uncorrelated NAT record
        # repeated the same sentence tens of times and named only an internal id.
        if summary.orphan_nat_policy_ids:
            rule = self.catalog.get("FRR-NAT-001")
            listed = ", ".join(summary.orphan_nat_policy_ids[:40])
            if len(summary.orphan_nat_policy_ids) > 40:
                listed += f", and {len(summary.orphan_nat_policy_ids) - 40} more"
            findings.append(
                Finding(
                    id="FRR-NAT-001:uncorrelated",
                    title=rule.title.format(policy_name="uncorrelated translations"),
                    severity=rule.severity,
                    description=rule.description,
                    evidence=[
                        Evidence(
                            location="nat_policies",
                            detail=f"{plural(len(summary.orphan_nat_policy_ids), 'NAT record')} could not be "
                            f"correlated with a security policy endpoint: {listed}.",
                        )
                    ],
                    benchmark_basis=rule.benchmarks,
                    compliance=rule.compliance,
                    references=rule.references,
                    attribution_confidence="confirmed",
                )
            )
        return findings

    def _finding(self, rule_id: str, finding_key: str, policy_name: str, path: ReachabilityPath) -> Finding:
        rule = self.catalog.get(rule_id)
        return Finding(
            id=f"{rule_id}:{finding_key}",
            title=rule.title.format(policy_name=policy_name),
            severity=rule.severity,
            description=rule.description,
            evidence=[Evidence(location=f"reachability.{path.policy_id}", detail="; ".join(path.gaps))],
            benchmark_basis=rule.benchmarks,
            compliance=rule.compliance,
            references=rule.references,
            vlan_id=path.destination_vlan_id,
            interface_name=path.egress_interface,
            zone=path.destination_zone,
            attribution_confidence=path.confidence,
            device_name=path.device_name,
            context_name=path.context_name,
        )

    def _nat_for(self, model, side, value):
        """Translations matching one endpoint, answered once per distinct value.

        Every endpoint of every rule scanned the whole NAT table.  Rules share
        endpoints heavily -- a real ASA here has 8,842 rules over a few hundred
        distinct addresses -- so the same scan was repeated tens of thousands of
        times and the review did not return.
        """
        cache = getattr(self, "_nat_cache", None)
        if cache is None or cache.get("model") != id(model):
            cache = self._nat_cache = {"model": id(model)}
        key = (side, value)
        cached = cache.get(key)
        if cached is None:
            index = cache.get(("index", side))
            if index is None:
                index = cache[("index", side)] = _NatIndex(
                    model.nat_policies, side, skip_identity=self._asa_nat(model)
                )
            cached = cache[key] = index.matching(value)
        return cached

    def _path(self, model, policy):
        expansion = self.expansion_engine.expand_policy(model, policy)
        sources = [item.value for item in expansion.sources]
        destinations = [item.value for item in expansion.destinations]
        services = [item.value for item in expansion.services]
        evidence = [ReachabilityEvidence(stage="policy", detail=f"{policy.name}: {policy.action}; services {', '.join(services) or 'not extracted'}")]
        gaps = list(expansion.diagnostics)
        nat_matches: list[NatPolicy] = []
        ambiguous_nat = False
        effective_sources = []
        effective_destinations = []
        for source in sources:
            matches = self._nat_for(model, "source", source)
            ambiguous_nat = ambiguous_nat or self._competing(matches, "source", model)
            nat_matches.extend(matches)
            effective_sources.append(self._translated_value(source, matches, "source", model))
        for destination in destinations:
            matches = self._nat_for(model, "destination", destination)
            ambiguous_nat = ambiguous_nat or self._competing(matches, "destination", model)
            nat_matches.extend(matches)
            effective_destinations.append(self._translated_value(destination, matches, "destination", model))
        nat_matches = list({nat.id: nat for nat in nat_matches}.values())
        if nat_matches and not ambiguous_nat:
            evidence.extend(ReachabilityEvidence(stage="nat", detail=self._nat_detail(nat)) for nat in nat_matches)
        elif ambiguous_nat:
            gaps.append(f"Multiple NAT policies compete for the same endpoint: {', '.join(nat.name for nat in nat_matches)}.")
            evidence.append(ReachabilityEvidence(stage="nat", detail="NAT selection is ambiguous.", status="partial"))
        else:
            evidence.append(ReachabilityEvidence(stage="nat", detail="No matching NAT translation extracted.", status="not-required"))
        target = self._first_ip(effective_destinations)
        route, connected = self._best_route(model, target) if target else (None, None)
        destination_interface = connected or self._route_interface(model, route)
        if target is None:
            gaps.append("Destination is not a resolvable IP/network; route selection cannot be proven.")
            evidence.append(ReachabilityEvidence(stage="route", detail="No resolvable destination for route lookup.", status="unresolved"))
        elif connected:
            evidence.append(ReachabilityEvidence(stage="route", detail=f"Connected network on {connected.name} contains {target}."))
        elif route:
            evidence.append(ReachabilityEvidence(stage="route", detail=f"Longest-prefix route {route.destination} via {route.gateway}, interface {route.interface or 'not specified'}."))
        else:
            gaps.append(f"No connected or static route was extracted for {target}.")
            evidence.append(ReachabilityEvidence(stage="route", detail=f"No route matched {target}.", status="unresolved"))
        if destination_interface:
            evidence.append(ReachabilityEvidence(stage="segment", detail=f"Egress {destination_interface.name}; VLAN {destination_interface.vlan_id if destination_interface.vlan_id is not None else 'not assigned'}; zone {destination_interface.zone or 'not assigned'}."))
        elif route:
            gaps.append("The selected route is not linked to an extracted interface/VLAN.")
        if policy.action.lower() not in {"allow", "permit", "accept"}:
            status, confidence = "confirmed", "high"
            evidence.append(ReachabilityEvidence(stage="decision", detail="Policy denies the matched traffic; forwarding is blocked."))
        elif target and (route or connected) and not ambiguous_nat:
            status = "confirmed" if destination_interface else "partial"
            confidence = "high" if destination_interface else "moderate"
        else:
            status = "partial" if evidence else "unresolved"
            confidence = "moderate" if target else "limited"
        context = model.context_name or model.device_name or "default"
        return ReachabilityPath(
            id=f"{context}:{policy.id}", policy_id=policy.id, policy_name=policy.name, action=policy.action,
            original_sources=sources, original_destinations=destinations,
            effective_sources=effective_sources, effective_destinations=effective_destinations,
            services=services, nat_policy_ids=[nat.id for nat in nat_matches],
            route_destination=route.destination if route else None, route_gateway=route.gateway if route else None,
            egress_interface=destination_interface.name if destination_interface else route.interface if route else None,
            destination_vlan_id=destination_interface.vlan_id if destination_interface else None,
            destination_zone=destination_interface.zone if destination_interface else None,
            status=status, confidence=confidence, evidence=evidence, gaps=list(dict.fromkeys(gaps)),
            device_name=model.device_name, context_name=model.context_name,
        ), {nat.id for nat in nat_matches}

    def _value_matches(self, original: str | None, translated: str | None, value: str) -> bool:
        return bool((original and self._overlaps(original, value)) or (translated and self._overlaps(translated, value)))

    #: ASA/FTD twice NAT: the only platform whose ``source static any any
    #: destination static PUB REAL`` the identity and same-mapping rules below
    #: were verified on. Every other vendor keeps the original logic, so its
    #: results do not move.
    _IDENTITY_NAT_VENDORS = {"cisco_asa", "cisco_firepower"}

    def _asa_nat(self, model) -> bool:
        vendor = getattr(model.vendor, "value", model.vendor)
        return vendor in self._IDENTITY_NAT_VENDORS

    def _competing(self, matches: list[NatPolicy], role: str, model=None) -> bool:
        """True when the endpoint's translation depends on which NAT rule wins.

        Several NAT rules that map the endpoint the same way -- one per published
        port, one public address -> one server for 443, 6443 and 9743 -- give the
        same result whichever applies, so they do not compete.
        """
        if len(matches) < 2:
            return False
        if model is None or not self._asa_nat(model):
            return True
        pairs = {
            (
                (nat.source if role == "source" else nat.destination) or "",
                (nat.translated_source if role == "source" else nat.translated_destination) or "",
            )
            for nat in matches
        }
        return len({pair[0].lower() for pair in pairs}) > 1 or len({pair[1].lower() for pair in pairs}) > 1

    def _translated_value(self, value: str, matches: list[NatPolicy], role: str, model=None) -> str:
        if not matches or self._competing(matches, role, model):
            return value
        nat = matches[0]
        original = nat.source if role == "source" else nat.destination
        translated = nat.translated_source if role == "source" else nat.translated_destination
        return translated if original and translated and self._overlaps(original, value) else value

    def _overlaps(self, left: str, right: str) -> bool:
        if left.lower() == right.lower():
            return True
        first = _network_of(left)
        second = _network_of(right)
        if first is None or second is None:
            return False
        return first.version == second.version and first.overlaps(second)

    def _first_ip(self, values: list[str]):
        for value in values:
            try:
                return ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
        return None

    def _best_route(self, model: CommonFirewallModel, target):
        # Rules share destinations; the lookup is the same for each one.
        cache = getattr(self, "_route_cache", None)
        if cache is None or cache.get("model") != id(model):
            cache = self._route_cache = {"model": id(model)}
        if target not in cache:
            cache[target] = self._lookup_route(model, target)
        return cache[target]

    def _lookup_route(self, model: CommonFirewallModel, target):
        connected = []
        for interface in model.interfaces:
            for prefix in interface.network_prefixes or ([interface.ip_address] if interface.ip_address else []):
                try:
                    network = ipaddress.ip_network(prefix, strict=False)
                    # ``subnet_of`` raises TypeError, not ValueError, when the
                    # two networks are different IP versions, so a single IPv6
                    # prefix on a dual-stack device aborted the whole review.
                    if network.version != target.version:
                        continue
                    if target.subnet_of(network) or target.overlaps(network):
                        connected.append((network.prefixlen, interface))
                except ValueError:
                    continue
        if connected:
            return None, max(connected, key=lambda item: item[0])[1]
        routes = []
        for route in model.routes:
            try:
                network = ipaddress.ip_network(route.destination, strict=False)
                if network.version != target.version:
                    continue
                if target.subnet_of(network) or target.overlaps(network):
                    routes.append((network.prefixlen, route))
            except ValueError:
                continue
        return (max(routes, key=lambda item: item[0])[1], None) if routes else (None, None)

    def _route_interface(self, model: CommonFirewallModel, route: Route | None) -> Interface | None:
        if not route or not route.interface:
            return None
        return next((item for item in model.interfaces if route.interface.lower() in {item.name.lower(), (item.zone or '').lower()}), None)

    def _nat_detail(self, nat: NatPolicy) -> str:
        return f"{nat.name}: source {nat.source or 'any'} → {nat.translated_source or 'unchanged'}; destination {nat.destination or 'any'} → {nat.translated_destination or 'unchanged'}."
