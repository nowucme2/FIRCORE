"""The network as the export describes it, drawn from the device outwards.

A configuration holds one device's view of the network: the segments it is
attached to, the routers it forwards through and the networks behind them,
the peers it builds tunnels to, and the rules that let traffic cross between
its segments.  This module turns that into nodes and links, per context, and
draws nothing the export does not state:

- a segment is a zone where the vendor names one, otherwise an interface;
- a router is a next-hop address the routing table names, placed on the
  segment whose connected network holds it;
- a segment's exposure comes from a zone type the vendor states, or a public
  address on it; one the export does not type is ``unclassified``, never
  assumed internal.

Vendor differences are absorbed here rather than in the canvas.  A FortiGate
lists every interface in its global section and assigns each to a VDOM, so an
interface whose zone names another context is drawn in that context.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from frr.application.rule_positions import inactive_policy_ids
from frr.domain.common_model import CommonFirewallModel, Interface
from frr.domain.findings import (
    ContextTopology,
    ExplainedFinding,
    NetworkTopology,
    TopologyFlow,
    TopologyLink,
    TopologyNode,
)

_ANY_TOKENS = {"any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0", ""}
_ZONE_EXPOSURE = {"WAN": "internet", "DMZ": "untrusted", "VPN": "untrusted", "WIFI": "untrusted", "LAN": "internal"}
_BAND_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
#: A flow lists enough rule names to recognise it; the count carries the rest.
_FLOW_NAME_LIMIT = 8
ANY_SEGMENT = "seg:any"
#: How a vendor is named to a reader; the enum value is a code.
VENDOR_NAMES = {
    "cisco_asa": "Cisco ASA",
    "cisco_ios": "Cisco IOS",
    "cisco_firepower": "Cisco Firepower",
    "fortinet_fortigate": "Fortinet FortiGate",
    "palo_alto_networks": "Palo Alto Networks",
    "check_point": "Check Point",
    "juniper_srx": "Juniper SRX",
    "sophos_firewall": "Sophos Firewall",
    "sonicwall": "SonicWall",
    "pfsense": "pfSense",
    "opnsense": "OPNsense",
    "arista_eos": "Arista EOS",
    "huawei_vrp": "Huawei VRP",
    "aruba_switch": "Aruba / HPE switch",
    "juniper_junos": "Juniper Junos",
}
#: The control id inside a finding id. FRR's own prefix first: a hostname such
#: as ``FGT-PRI-01`` has the same shape, and matched first it made the rule id
#: unreadable, so no flow on that firewall carried its findings.
_FRR_CONTROL_ID = re.compile(r"\bFRR-[A-Z0-9]+-\d+")
_CONTROL_ID = re.compile(r"\b[A-Z][A-Z0-9]*-[A-Z0-9]+-\d+")


def _network(text: str | None) -> ipaddress._BaseNetwork | None:
    """Read ``a.b.c.d/nn`` or ``a.b.c.d m.m.m.m``; ``None`` for anything else."""
    value = str(text or "").strip()
    if not value:
        return None
    parts = value.split()
    if len(parts) == 2:
        value = f"{parts[0]}/{parts[1]}"
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _address(text: str | None) -> ipaddress._BaseAddress | None:
    value = str(text or "").strip().split("/")[0].split()[0] if str(text or "").strip() else ""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return None if address.is_unspecified else address


def _display_network(text: str) -> str:
    network = _network(text)
    return str(network) if network is not None else str(text).strip()


def _is_default(text: str | None) -> bool:
    value = str(text or "").strip().lower()
    if value == "default":
        return True
    network = _network(value)
    return network is not None and network.prefixlen == 0


def _is_public(network: ipaddress._BaseNetwork) -> bool:
    return not (
        network.is_private
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_reserved
        or network.is_unspecified
    )


class TopologyBuilder:
    def build(
        self,
        contexts: list[CommonFirewallModel],
        findings: list[ExplainedFinding] | None = None,
    ) -> NetworkTopology:
        context_names = {str(item.context_name or "").strip().lower() for item in contexts if item.context_name}
        # Interfaces a global section assigns to another context, keyed by it.
        assigned: dict[str, list[Interface]] = defaultdict(list)
        for context in contexts:
            for interface in context.interfaces:
                zone = str(interface.zone or "").strip().lower()
                own = str(context.context_name or "").strip().lower()
                if zone and zone != own and zone in context_names:
                    assigned[zone].append(interface)

        by_policy = self._findings_by_policy(findings or [])
        maps: list[ContextTopology] = []
        for context in contexts:
            own = str(context.context_name or "").strip().lower()
            interfaces = [
                interface
                for interface in context.interfaces
                if str(interface.zone or "").strip().lower() in {"", own}
                or str(interface.zone or "").strip().lower() not in context_names
            ] + assigned.get(own, [])
            topology = self._context(context, interfaces, context_names, by_policy.get(own, {}))
            if topology is not None:
                maps.append(topology)
        return NetworkTopology(contexts=maps)

    @staticmethod
    def _findings_by_policy(findings: list[ExplainedFinding]) -> dict[str, dict[str, list[ExplainedFinding]]]:
        """Findings keyed by context, then by the rule id their id names."""
        grouped: dict[str, dict[str, list[ExplainedFinding]]] = defaultdict(lambda: defaultdict(list))
        for finding in findings:
            if finding.assessment_status == "informational":
                continue
            # ``[context:]CONTROL-ID:subject[:detail]`` -- the subject follows
            # the control id, and a context prefix may precede it.
            match = _FRR_CONTROL_ID.search(finding.id) or _CONTROL_ID.search(finding.id)
            if not match:
                continue
            subject = finding.id[match.end():].lstrip(":")
            if not subject:
                continue
            context = str(finding.context_name or "").strip().lower()
            grouped[context][subject].append(finding)
            if ":" in subject:
                grouped[context][subject.split(":", 1)[0]].append(finding)
        return grouped

    def _context(
        self,
        context: CommonFirewallModel,
        interfaces: list[Interface],
        context_names: set[str],
        findings_by_policy: dict[str, list[ExplainedFinding]],
    ) -> ContextTopology | None:
        own = str(context.context_name or "").strip().lower()
        zone_types = {
            str(zone.name).strip().lower(): str(zone.zone_type or "").upper()
            for zone in context.zone_details
            if zone.name
        }
        device_id = "device"
        device_label = context.device_name or context.system_settings.hostname or "Device"
        nodes: dict[str, TopologyNode] = {}
        links: list[TopologyLink] = []
        notes: list[str] = []

        # --- segments -------------------------------------------------------
        segment_of_name: dict[str, str] = {}
        segment_prefixes: dict[str, list[ipaddress._BaseNetwork]] = defaultdict(list)
        skipped = 0
        for interface in interfaces:
            zone = str(interface.zone or "").strip()
            # A zone that only names a context is the VDOM binding, not a zone.
            real_zone = zone if zone and zone.lower() not in context_names and zone.lower() != own else ""
            prefixes = [
                network
                for network in (_network(value) for value in interface.network_prefixes)
                if network is not None and network.prefixlen > 0
            ]
            if not real_zone and not prefixes:
                skipped += 1
                continue
            label = real_zone or interface.name
            segment_id = f"seg:{label.lower()}"
            node = nodes.get(segment_id)
            if node is None:
                zone_type = zone_types.get(label.lower()) if real_zone else None
                node = TopologyNode(id=segment_id, kind="segment", label=label, zone_type=zone_type or None)
                nodes[segment_id] = node
                links.append(TopologyLink(source=device_id, target=segment_id, kind="interface"))
            node.interfaces.append(
                {
                    "name": interface.name,
                    "ip_address": self._display_ip(interface.ip_address),
                    "vlan_id": interface.vlan_id,
                    "enabled": interface.enabled,
                    "management_services": list(interface.management_services),
                }
            )
            for network in prefixes:
                if str(network) not in node.networks:
                    node.networks.append(str(network))
                    segment_prefixes[segment_id].append(network)
            segment_of_name[interface.name.lower()] = segment_id
            segment_of_name[label.lower()] = segment_id
        # Zones the vendor declares that carry no interface still take rules.
        for zone in context.zone_details:
            segment_id = f"seg:{zone.name.lower()}"
            if zone.name and segment_id not in nodes and self._zone_in_rules(context, zone.name):
                nodes[segment_id] = TopologyNode(
                    id=segment_id, kind="segment", label=zone.name, zone_type=(zone.zone_type or "").upper() or None
                )
                links.append(TopologyLink(source=device_id, target=segment_id, kind="interface"))
                segment_of_name[zone.name.lower()] = segment_id
        if skipped:
            notes.append(
                f"{skipped} interface(s) with no address and no zone of their own are not drawn; "
                "they appear in the Interfaces table."
            )

        # --- routers and routed networks ------------------------------------
        default_exits: list[str] = []
        routers: dict[str, TopologyNode] = {}
        unplaced = 0
        for route in context.routes:
            gateway = _address(route.gateway)
            segment_id = segment_of_name.get(str(route.interface or "").strip().lower())
            if gateway is not None and segment_id is None:
                segment_id = next(
                    (sid for sid, networks in segment_prefixes.items() if any(gateway in net for net in networks)),
                    None,
                )
            destination = "default" if _is_default(route.destination) else _display_network(route.destination)
            if gateway is None:
                # A route bound to an interface with no next hop (a tunnel, a
                # point-to-point link) leaves straight from that segment.
                if segment_id is None:
                    unplaced += 1
                    continue
                if destination == "default":
                    default_exits.append(segment_id)
                elif destination not in nodes[segment_id].networks:
                    nodes[segment_id].networks.append(destination)
                continue
            router_id = f"rtr:{gateway}"
            router = routers.get(router_id)
            if router is None:
                router = TopologyNode(id=router_id, kind="router", label=str(gateway), sublabel="next hop")
                routers[router_id] = router
                nodes[router_id] = router
                links.append(
                    TopologyLink(source=segment_id or device_id, target=router_id, kind="route")
                )
            if destination == "default":
                default_exits.append(router_id)
            elif destination not in router.networks:
                router.networks.append(destination)
        for router in routers.values():
            count = len(router.networks)
            parts = [f"{count} network{'s' if count != 1 else ''}"] if count else []
            if router.id in default_exits:
                parts.append("default route")
            router.sublabel = " + ".join(parts) or "next hop"
        if unplaced:
            notes.append(f"{unplaced} route(s) name no next hop or known interface and are not drawn.")

        # --- exposure -------------------------------------------------------
        for node in nodes.values():
            if node.kind != "segment":
                continue
            node.exposure = _ZONE_EXPOSURE.get(node.zone_type or "", "")
            if not node.exposure:
                public = any(_is_public(net) for net in segment_prefixes.get(node.id, []))
                node.exposure = "internet" if public else "unclassified"
            node.sublabel = self._segment_sublabel(node)

        # --- the internet / upstream ---------------------------------------
        internet_segments = [n.id for n in nodes.values() if n.kind == "segment" and n.exposure == "internet"]
        exits = list(dict.fromkeys(default_exits))
        if exits or internet_segments:
            reaches_internet = bool(internet_segments) or any(
                nodes[exit_id].kind == "segment" and nodes[exit_id].exposure == "internet" for exit_id in exits
            )
            nodes["internet"] = TopologyNode(
                id="internet",
                kind="internet",
                label="Internet" if reaches_internet else "Upstream network",
                sublabel="default route" if exits else "internet-facing segment",
            )
            for exit_id in exits:
                links.append(TopologyLink(source=exit_id, target="internet", kind="default-route", label="0.0.0.0/0"))
            if not exits:
                for segment_id in internet_segments:
                    links.append(TopologyLink(source=segment_id, target="internet", kind="default-route"))

        # --- VPN peers ------------------------------------------------------
        disabled_vpns = 0
        for vpn in context.vpn_configuration:
            if not vpn.enabled:
                disabled_vpns += 1
                continue
            peer = str(vpn.peer or "").strip()
            node_id = f"vpn:{(peer or vpn.name).lower()}"
            if node_id in nodes:
                continue
            # FortiOS names a route-based tunnel's interface after the tunnel,
            # so the export holds both an interface "Tunnel2" and a VPN
            # "Tunnel2". Drawn apart, every tunnel appeared twice; the far
            # end belongs beyond the tunnel's own segment.
            tunnel_segment = segment_of_name.get(vpn.name.strip().lower())
            if tunnel_segment is not None:
                nodes[node_id] = TopologyNode(
                    id=node_id,
                    kind="vpn",
                    label=peer or "peer not stated",
                    sublabel=f"peer of {vpn.name}",
                )
                links.append(TopologyLink(source=tunnel_segment, target=node_id, kind="vpn"))
                continue
            nodes[node_id] = TopologyNode(
                id=node_id,
                kind="vpn",
                label=vpn.name,
                sublabel=peer or "peer not stated",
            )
            links.append(TopologyLink(source=device_id, target=node_id, kind="vpn"))
        if disabled_vpns:
            notes.append(f"{disabled_vpns} disabled VPN(s) are not drawn.")

        flows = self._flows(context, segment_of_name, findings_by_policy)
        # A context with nothing to draw (a FortiGate root VDOM that holds only
        # global settings) gets no map rather than a lone box.
        if not nodes:
            return None
        device = TopologyNode(
            id=device_id,
            kind="device",
            label=device_label,
            sublabel=" · ".join(
                part
                for part in (
                    # A parser that only knows the vendor writes its code as the type.
                    VENDOR_NAMES.get(context.device_type or "", context.device_type)
                    or VENDOR_NAMES.get(context.vendor.value, context.vendor.value),
                    context.context_name if context.context_name and context.context_name != device_label else "",
                )
                if part
            ),
        )
        return ContextTopology(
            context_name=context.context_name or device_label,
            device_label=device_label,
            nodes=[device, *nodes.values()],
            links=links,
            flows=flows,
            notes=notes,
        )

    @staticmethod
    def _display_ip(value: str | None) -> str | None:
        address = _address(value)
        if address is None:
            return None
        network = _network(value)
        return f"{address}/{network.prefixlen}" if network is not None and network.prefixlen < address.max_prefixlen else str(address)

    @staticmethod
    def _segment_sublabel(node: TopologyNode) -> str:
        if node.networks:
            first = node.networks[0]
            return first if len(node.networks) == 1 else f"{first} +{len(node.networks) - 1}"
        if node.interfaces:
            count = len(node.interfaces)
            return f"{count} interface{'s' if count != 1 else ''}, no address"
        return "no interface in export"

    @staticmethod
    def _zone_in_rules(context: CommonFirewallModel, zone: str) -> bool:
        wanted = zone.lower()
        return any(
            wanted in {value.lower() for value in [*policy.source_zones, *policy.destination_zones]}
            for policy in context.security_policies
        )

    @staticmethod
    def _flows(
        context: CommonFirewallModel,
        segment_of_name: dict[str, str],
        findings_by_policy: dict[str, list[ExplainedFinding]],
    ) -> list[TopologyFlow]:
        def sides(values: list[str]) -> set[str]:
            if not values or any(str(v).strip().lower() in _ANY_TOKENS for v in values):
                return {ANY_SEGMENT}
            placed = {segment_of_name.get(str(v).strip().lower()) for v in values}
            placed.discard(None)
            return placed or set()

        aggregate: dict[tuple[str, str], dict] = {}
        # A rule whose schedule has ended lets nothing through: no arrow.
        inactive = inactive_policy_ids(context)
        for policy in context.security_policies:
            if policy.disabled or policy.action != "allow" or not policy.enforced or policy.id in inactive:
                continue
            sources = sides(policy.source_zones)
            targets = sides(policy.destination_zones)
            policy_findings = findings_by_policy.get(policy.id, [])
            for source in sources:
                for target in targets:
                    if source == target == ANY_SEGMENT and not (policy.source_zones or policy.destination_zones):
                        # A rule that names no zones is not a zone-to-zone
                        # flow on a platform without zones; leave it off.
                        continue
                    entry = aggregate.setdefault(
                        (source, target), {"count": 0, "names": [], "ids": [], "findings": 0, "band": None}
                    )
                    entry["count"] += 1
                    entry["ids"].append(policy.id)
                    if len(entry["names"]) < _FLOW_NAME_LIMIT:
                        entry["names"].append(policy.name)
                    entry["findings"] += len(policy_findings)
                    for finding in policy_findings:
                        band = finding.risk.band if finding.risk else None
                        if band and (entry["band"] is None or _BAND_RANK[band] < _BAND_RANK[entry["band"]]):
                            entry["band"] = band
        return [
            TopologyFlow(
                source=source,
                target=target,
                rule_count=entry["count"],
                rule_names=entry["names"],
                rule_ids=entry["ids"],
                finding_count=entry["findings"],
                top_band=entry["band"],
            )
            for (source, target), entry in sorted(aggregate.items(), key=lambda item: -item[1]["count"])
        ]
