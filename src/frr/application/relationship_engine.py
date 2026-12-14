from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import (
    PolicyRelationship,
    RelationshipLink,
    RelationshipSummary,
    TopologySegment,
    TopologyTrafficPath,
)


def _index(items, *keys) -> dict[str, list[tuple[int, object]]]:
    """Items by each lower-cased key value, with their position kept.

    Every link used to be found by scanning the whole object, group, service,
    NAT, VPN and route list once per rule: rules times objects, which on the
    9 MB FTD export here was most of a review that took over twenty minutes.
    The position lets a lookup return links in the order the scan did.
    """
    index: dict[str, list[tuple[int, object]]] = {}
    for position, item in enumerate(items):
        for key in keys:
            value = getattr(item, key, None)
            if value:
                bucket = index.setdefault(value.lower(), [])
                if not bucket or bucket[-1][0] != position:
                    bucket.append((position, item))
    return index


def _lookup(index: dict[str, list[tuple[int, object]]], names) -> list:
    found: dict[int, object] = {}
    for name in names:
        for position, item in index.get(name, ()):
            found[position] = item
    return [found[position] for position in sorted(found)]


class RelationshipEngine:
    def build(self, model: CommonFirewallModel) -> RelationshipSummary:
        self._indexes = {
            "address": _index(model.address_objects, "name"),
            "group": _index(model.object_groups, "name"),
            "service": _index(model.service_objects, "name"),
            "zone": _index([i for i in model.interfaces if i.zone], "zone"),
            "nat": _index(model.nat_policies, "source", "destination"),
            "vpn": _index(model.vpn_configuration, "name", "peer"),
            "route": _index(model.routes, "destination", "interface"),
        }
        policies = [self._policy_relationship(model, policy) for policy in model.security_policies]
        total_links = sum(self._link_count(policy) for policy in policies)
        segments = self._topology_segments(model)
        paths = [self._topology_path(model, policy, segments) for policy in model.security_policies]
        return RelationshipSummary(
            policies=policies,
            total_links=total_links,
            topology_segments=segments,
            topology_paths=paths,
            unresolved_path_count=len([path for path in paths if path.evidence_status != "confirmed"]),
        )


    def _topology_segments(self, model: CommonFirewallModel) -> list[TopologySegment]:
        segments = []
        context = model.context_name or model.device_name or "default"
        for interface in model.interfaces:
            if interface.vlan_id is None and not interface.zone:
                continue
            segment_id = f"{context}:{interface.name}"
            label = f"VLAN {interface.vlan_id}" if interface.vlan_id is not None else interface.zone or interface.name
            segments.append(
                TopologySegment(
                    id=segment_id,
                    label=label,
                    device_name=model.device_name,
                    context_name=model.context_name,
                    interface_name=interface.name,
                    parent_interface=interface.parent_interface,
                    vlan_id=interface.vlan_id,
                    zone=interface.zone,
                    ip_address=interface.ip_address,
                    network_prefixes=interface.network_prefixes,
                    evidence_status="confirmed" if interface.vlan_id is not None and interface.zone else "partial",
                )
            )
        return segments

    def _topology_path(
        self,
        model: CommonFirewallModel,
        policy: SecurityPolicy,
        segments: list[TopologySegment],
    ) -> TopologyTrafficPath:
        source_zones = {zone.lower() for zone in policy.source_zones}
        destination_zones = {zone.lower() for zone in policy.destination_zones}
        source = [item for item in segments if item.zone and item.zone.lower() in source_zones]
        destination = [item for item in segments if item.zone and item.zone.lower() in destination_zones]
        if policy.attached_interface:
            attached = [item for item in segments if item.interface_name == policy.attached_interface]
            if policy.direction == "out" and not destination:
                destination = attached
            elif not source:
                source = attached
        gaps = []
        if not source:
            gaps.append("Source VLAN/interface is not proven by the export.")
        if not destination:
            gaps.append("Destination VLAN/interface is not proven by the export.")
        if not policy.services:
            gaps.append("Service match is not extracted.")
        status = "confirmed" if source and destination and policy.services else "partial"
        context = model.context_name or model.device_name or "default"
        return TopologyTrafficPath(
            id=f"{context}:{policy.id}",
            policy_id=policy.id,
            policy_name=policy.name,
            action=policy.action,
            services=policy.services,
            source_segment_ids=[item.id for item in source],
            destination_segment_ids=[item.id for item in destination],
            source_labels=policy.source_zones or policy.sources,
            destination_labels=policy.destination_zones or policy.destinations,
            rulebase_name=policy.rulebase_name,
            sequence=policy.sequence,
            evidence_status=status,
            gaps=gaps,
        )

    def _policy_relationship(
        self, model: CommonFirewallModel, policy: SecurityPolicy
    ) -> PolicyRelationship:
        source_zones = self._zone_links(policy.source_zones)
        destination_zones = self._zone_links(policy.destination_zones)
        return PolicyRelationship(
            policy_id=policy.id,
            policy_name=policy.name,
            action=policy.action,
            disabled=policy.disabled,
            device_name=model.device_name,
            context_name=model.context_name,
            context_type=model.context_type,
            rulebase_name=policy.rulebase_name,
            sequence=policy.sequence,
            attached_interface=policy.attached_interface,
            direction=policy.direction,
            source_zones=source_zones,
            destination_zones=destination_zones,
            source_interfaces=self._interface_links(model, policy.source_zones),
            destination_interfaces=self._interface_links(model, policy.destination_zones),
            source_objects=self._object_links(model, policy.sources, "source"),
            destination_objects=self._object_links(model, policy.destinations, "destination"),
            services=self._service_links(model, policy.services),
            nat_policies=self._nat_links(model, policy),
            vpn=self._vpn_links(model, policy),
            routes=self._route_links(model, policy),
        )

    def _zone_links(self, zones: list[str]) -> list[RelationshipLink]:
        return [
            RelationshipLink(link_type="zone", name=zone, detail="Referenced by security policy.")
            for zone in zones
        ]

    def _interface_links(self, model: CommonFirewallModel, zones: list[str]) -> list[RelationshipLink]:
        if not zones:
            return []
        normalized_zones = {zone.lower() for zone in zones}
        return [
            RelationshipLink(
                link_type="interface",
                name=interface.name,
                detail=f"Zone {interface.zone or 'unassigned'}, IP {interface.ip_address or 'not set'}",
            )
            for interface in _lookup(self._indexes["zone"], normalized_zones)
        ]

    def _object_links(
        self, model: CommonFirewallModel, names: list[str], role: str
    ) -> list[RelationshipLink]:
        if self._contains_any(names):
            return [RelationshipLink(link_type="object", name="Any", detail=f"Any {role} object.")]
        normalized_names = {name.lower() for name in names}
        links = [
            RelationshipLink(link_type="object", name=obj.name, detail=obj.value)
            for obj in _lookup(self._indexes["address"], normalized_names)
        ]
        links.extend(
            RelationshipLink(
                link_type="object_group",
                name=group.name,
                detail=", ".join(group.members) or "No members extracted.",
            )
            for group in _lookup(self._indexes["group"], normalized_names)
        )
        return links

    def _service_links(
        self, model: CommonFirewallModel, names: list[str]
    ) -> list[RelationshipLink]:
        if self._contains_any(names):
            return [RelationshipLink(link_type="service", name="Any", detail="Any service.")]
        normalized_names = {name.lower() for name in names}
        return [
            RelationshipLink(
                link_type="service",
                name=service.name,
                detail=f"{service.protocol}/{service.port or 'any'}",
            )
            for service in _lookup(self._indexes["service"], normalized_names)
        ]

    def _nat_links(
        self, model: CommonFirewallModel, policy: SecurityPolicy
    ) -> list[RelationshipLink]:
        policy_values = self._policy_values(policy)
        return [
            RelationshipLink(
                link_type="nat",
                name=nat.name,
                detail=(
                    f"{nat.source or 'any'} -> {nat.translated_source or nat.destination or 'not set'}; "
                    f"destination {nat.destination or 'any'}"
                ),
            )
            for nat in _lookup(self._indexes["nat"], policy_values)
        ]

    def _vpn_links(
        self, model: CommonFirewallModel, policy: SecurityPolicy
    ) -> list[RelationshipLink]:
        policy_values = self._policy_values(policy)
        return [
            RelationshipLink(
                link_type="vpn",
                name=vpn.name,
                detail=f"Peer {vpn.peer or 'not set'}, {'enabled' if vpn.enabled else 'disabled'}",
            )
            for vpn in _lookup(self._indexes["vpn"], policy_values)
        ]

    def _route_links(
        self, model: CommonFirewallModel, policy: SecurityPolicy
    ) -> list[RelationshipLink]:
        policy_values = self._policy_values(policy)
        return [
            RelationshipLink(
                link_type="route",
                name=route.destination,
                detail=f"Gateway {route.gateway}, interface {route.interface or 'unassigned'}",
            )
            for route in (
                model.routes[:5]
                if self._contains_any(policy.sources + policy.destinations)
                else _lookup(self._indexes["route"], policy_values)
            )
        ][:5]

    def _policy_values(self, policy: SecurityPolicy) -> set[str]:
        values = [
            *policy.source_zones,
            *policy.destination_zones,
            *policy.sources,
            *policy.destinations,
            *policy.services,
        ]
        return {value.lower() for value in values if value}

    def _matches_any(self, policy_values: set[str], candidates: list[str | None]) -> bool:
        return any(candidate and candidate.lower() in policy_values for candidate in candidates)

    def _contains_any(self, values: list[str]) -> bool:
        return not values or any(value.lower() == "any" for value in values)

    def _link_count(self, policy: PolicyRelationship) -> int:
        return sum(
            len(value)
            for value in (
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
