import ipaddress
import re

from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import ExpandedObjectValue, ObjectExpansionSummary, PolicyObjectExpansion


class ObjectExpansionEngine:
    def build(self, contexts: list[CommonFirewallModel]) -> ObjectExpansionSummary:
        policies = []
        diagnostics = []
        expanded_count = 0
        for model in contexts:
            for policy in model.security_policies:
                expansion = self.expand_policy(model, policy)
                policies.append(expansion)
                diagnostics.extend(expansion.diagnostics)
                expanded_count += sum(
                    len([value for value in values if len(value.provenance) > 1])
                    for values in (expansion.sources, expansion.destinations, expansion.services)
                )
        unique = list(dict.fromkeys(diagnostics))
        return ObjectExpansionSummary(
            policies=policies,
            expanded_reference_count=expanded_count,
            unresolved_reference_count=len([item for item in unique if item.startswith("Unresolved")]),
            circular_reference_count=len([item for item in unique if item.startswith("Circular")]),
            diagnostics=unique,
        )

    def expanded_model(self, model: CommonFirewallModel) -> CommonFirewallModel:
        expanded = model.model_copy(deep=True)
        for policy in expanded.security_policies:
            result = self.expand_policy(model, policy)
            policy.sources = [item.value for item in result.sources]
            policy.destinations = [item.value for item in result.destinations]
            policy.services = [item.value for item in result.services]
        return expanded

    def expand_policy(self, model, policy) -> PolicyObjectExpansion:
        diagnostics: list[str] = []
        return PolicyObjectExpansion(
            policy_id=policy.id,
            policy_name=policy.name,
            sources=self._expand(model, policy.sources, "address", diagnostics),
            destinations=self._expand(model, policy.destinations, "address", diagnostics),
            services=self._expand(model, policy.services, "service", diagnostics),
            diagnostics=list(dict.fromkeys(diagnostics)),
        )

    def _indexes(self, model, role):
        """Name lookups for one model, built once instead of once per field.

        These were rebuilt inside every ``_expand`` call -- three times per
        rule.  On a real 8,842-rule ASA carrying 813 addresses, 394 services
        and 482 groups that is tens of millions of dictionary inserts, and the
        review did not return; the engine is also called again per rule by
        reachability analysis.
        """
        cache = getattr(self, "_index_cache", None)
        if cache is None:
            cache = self._index_cache = {}
        key = (id(model), role)
        cached = cache.get(key)
        if cached is not None:
            return cached
        built = self._build_indexes(model, role)
        # Keyed on object identity, so entries must not outlive the model they
        # describe -- but only *other* models' entries may be dropped.  Clearing
        # the whole cache here meant the two roles evicted each other: a rule
        # asks for addresses, then addresses, then services, so every role
        # switch rebuilt every index.  On a 2,651-rule export that was 10,604
        # rebuilds of the same dictionaries and 32% of the review.
        for stale in [existing for existing in cache if existing[0] != id(model)]:
            del cache[stale]
        cache[key] = built
        return built

    def _build_indexes(self, model, role):
        address = {item.name.lower(): item for item in model.address_objects}
        services = {item.name.lower(): item for item in model.service_objects}
        # An address group and a service group may share a name (a real
        # FortiGate export has both a ``Zabbix`` address group and a ``Zabbix``
        # service group).  Resolve the one whose namespace matches what the
        # rule field is asking for, so a service reference cannot return
        # addresses.
        groups: dict = {}
        for item in model.object_groups:
            key = item.name.lower()
            if key not in groups or item.kind == role:
                groups[key] = item
        return address, services, groups

    def _memo(self, model) -> dict:
        """Top-level resolutions for one model.

        A rule names an object or group; what it expands to depends only on
        the model, not on the rule.  The same group was expanded again for
        every rule that named it, and again by each pass that expands (the
        summary, the expanded model, reachability): on a 38,771-rule FTD
        export that was most of two minutes.  Held with the model itself so a
        recycled ``id`` can never return another model's values.
        """
        held = getattr(self, "_memo_cache", None)
        if held is None or held[0] is not model:
            held = self._memo_cache = (model, {})
        return held[1]

    def _expand(self, model, names, role, diagnostics):
        address, services, groups = self._indexes(model, role)
        memo = self._memo(model)
        values = []
        for name in names:
            cached = memo.get((role, name))
            if cached is None:
                found: list[str] = []
                cached = memo[(role, name)] = (
                    self._resolve(name, role, address, services, groups, [], found, False),
                    found,
                )
            values.extend(cached[0])
            diagnostics.extend(cached[1])
        deduplicated = {}
        for item in values:
            deduplicated.setdefault((item.value.lower(), tuple(item.provenance)), item)
        return list(deduplicated.values())

    def _resolve(self, name, role, address, services, groups, trail, diagnostics, from_group):
        key = name.lower().strip('"')
        if key in {"any", "all"}:
            return [ExpandedObjectValue(value="any", value_type=role, provenance=[*trail, name])]
        if key in groups:
            if key in {item.lower() for item in trail}:
                chain = " -> ".join([*trail, groups[key].name])
                diagnostics.append(f"Circular group reference: {chain}")
                return []
            group = groups[key]
            if not group.members:
                diagnostics.append(f"Unresolved empty group: {group.name}")
                return []
            output = []
            for member in group.members:
                output.extend(self._resolve(member, role, address, services, groups, [*trail, group.name], diagnostics, True))
            return output
        if role == "address" and key in address:
            item = address[key]
            return [ExpandedObjectValue(value=item.value, value_type="address", provenance=[*trail, item.name])]
        if role == "service" and key in services:
            item = services[key]
            if item.entries:
                return [
                    ExpandedObjectValue(value=entry, value_type="service", provenance=[*trail, item.name])
                    for entry in item.entries
                ]
            value = f"{item.protocol}/{item.port}" if item.port else item.protocol
            return [ExpandedObjectValue(value=value, value_type="service", provenance=[*trail, item.name])]
        if from_group and not self._literal(name, role):
            diagnostics.append(f"Unresolved {role} group member: {' -> '.join([*trail, name])}")
        return [ExpandedObjectValue(value=name, value_type=role, provenance=[*trail, name])]

    def _literal(self, value: str, role: str) -> bool:
        if role == "address":
            try:
                ipaddress.ip_network(value, strict=False)
                return True
            except ValueError:
                return bool(re.match(r"^[\w.-]+\.[a-z]{2,}$", value, re.I))
        return bool(re.match(r"^(?:tcp|udp|icmp|ip)(?:/|$)", value, re.I) or value.isdigit())
