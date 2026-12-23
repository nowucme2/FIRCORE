"""Interfaces, routing, layer-2 protections and VLANs."""

from frr.application.checks.base import DeterministicCheck, _join, describe_policy, is_layer2_port
from frr.application.flow_semantics import is_negated
from frr.domain.common_model import CommonFirewallModel, FirewallVendor
from frr.domain.findings import Evidence, Finding

#: How each switch platform states the device-wide guard, so the evidence names
#: the command the reader would look for on their own device.
_BPDU_GUARD_DEFAULT = {
    FirewallVendor.CISCO_IOS: "'spanning-tree portfast bpduguard default' (IOS) or "
    "'spanning-tree port type edge bpduguard default' (NX-OS)",
    FirewallVendor.ARISTA_EOS: "'spanning-tree edge-port bpduguard default'",
    FirewallVendor.HUAWEI_VRP: "'stp bpdu-protection'",
    FirewallVendor.ARUBA: "'spanning-tree <ports> bpdu-protection' (ArubaOS-Switch) or 'spanning-tree bpdu-guard' (AOS-CX)",
    FirewallVendor.JUNIPER_JUNOS: "'set protocols rstp bpdu-block-on-edge'",
}
_LOOP_GUARD_DEFAULT = {
    FirewallVendor.CISCO_IOS: "'spanning-tree loopguard default'",
    FirewallVendor.ARISTA_EOS: "'spanning-tree guard loop default'",
    FirewallVendor.HUAWEI_VRP: "'stp loop-protection' on root and alternate ports",
    FirewallVendor.ARUBA: "'loop-protect' on the edge ports",
    FirewallVendor.JUNIPER_JUNOS: "'bpdu-timeout-action block' on the uplinks",
}


class TrunkNegotiationCheck(DeterministicCheck):
    id = "FRR-L2-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if interface.switchport_mode != "trunk" or interface.negotiation_disabled:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}.switchport_mode",
                            detail="Trunk port without 'switchport nonegotiate'; "
                            "Dynamic Trunking Protocol remains active.",
                        )
                    ],
                    title_values={"interface": interface.name},
                    target_values=self.interface_target(interface),
                )
            )
        return findings


class AccessPortSecurityCheck(DeterministicCheck):
    """Report a switch with no port security on any access port.

    Reported once for the device.  Emitting one finding per unprotected port
    would put 49 identical medium-severity items in a report for a condition an
    assessor remediates with a single template change.
    """

    id = "FRR-L2-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        # Port security applies to a physical access port.  A port-channel is a
        # logical bundle and does not accept the command, so counting one
        # overstates the exposure and puts an interface in the evidence that
        # the reader cannot act on.
        access_ports = [
            interface
            for interface in model.interfaces
            if interface.interface_type == "switchport"
            and interface.switchport_mode != "trunk"
            # A shut port carries nothing, and a bundle member is configured
            # through its port-channel.
            and interface.enabled
            and not interface.parent_interface
            and not interface.name.lower().startswith(("port-channel", "po"))
        ]
        if not access_ports or any(port.port_security_enabled for port in access_ports):
            return []
        sample = ", ".join(port.name for port in access_ports[:5])
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="interfaces.switchport.port_security",
                        detail=f"None of the {len(access_ports)} access ports configure "
                        f"'switchport port-security' (for example {sample}).",
                    )
                ],
            )
        ]


class BpduFilterCancelsGuardCheck(DeterministicCheck):
    id = "FRR-L2-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        if not (model.layer2.bpdu_guard_default and model.layer2.bpdu_filter_default):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="layer2.bpdu_filter_default",
                        detail="'spanning-tree portfast bpduguard default' and "
                        "'spanning-tree portfast bpdufilter default' are both set; the filter "
                        "discards the BPDUs the guard relies on, so edge ports are unprotected.",
                    )
                ],
            )
        ]


class BpduGuardNotEnabledCheck(DeterministicCheck):
    """Report a switch that enables BPDU Guard nowhere.

    Scoped to the device rather than the port: BPDU Guard is normally applied
    with one global default, so a per-port finding would repeat a single
    remediation across every edge port.  ``FRR-L2-002`` still reports the
    narrower case of a PortFast port that opts out of an otherwise present
    guard.
    """

    id = "FRR-L2-005"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.layer2.spanning_tree_capable:
            return []
        if model.layer2.bpdu_guard_default:
            return []
        if any(interface.bpdu_guard_enabled for interface in model.interfaces):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="layer2.bpdu_guard_default",
                        detail=f"No {_BPDU_GUARD_DEFAULT.get(model.vendor, 'device-wide BPDU Guard default')}, "
                        "and no interface enables the guard individually.",
                    )
                ],
            )
        ]


class RootGuardNotEnabledCheck(DeterministicCheck):
    """Report a switch with root guard on no port at all.

    Deliberately narrower than the equivalent third-party check, which reports
    the device whenever any port lacks the guard.  Root guard belongs on ports
    facing equipment that must never become root bridge, not on every port, so
    "some ports have it" is a design decision an assessor cannot overrule from
    the configuration alone.  Reporting only the total absence keeps the finding
    actionable.
    """

    id = "FRR-L2-006"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.layer2.spanning_tree_capable:
            return []
        switch_ports = [
            interface
            for interface in model.interfaces
            if interface.interface_type == "switchport"
        ]
        if not switch_ports:
            return []
        if any(interface.root_guard_enabled for interface in model.interfaces):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="interfaces.spanning_tree.guard_root",
                        detail=f"None of the {len(switch_ports)} switch ports configure "
                        "'spanning-tree guard root'.",
                    )
                ],
            )
        ]


class LoopGuardNotEnabledCheck(DeterministicCheck):
    id = "FRR-L2-007"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.layer2.spanning_tree_capable:
            return []
        if model.layer2.loop_guard_default:
            return []
        switch_ports = [
            interface
            for interface in model.interfaces
            if interface.interface_type == "switchport"
        ]
        if not switch_ports:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="layer2.loop_guard_default",
                        detail=f"{_LOOP_GUARD_DEFAULT.get(model.vendor, 'Loop guard')} is not configured, so a "
                        "unidirectional link on a blocking port can open a forwarding loop.",
                    )
                ],
            )
        ]


class UnconfiguredInterfaceCheck(DeterministicCheck):
    """Report ports that carry no configuration at all.

    An ``interface`` block with an empty body is a port nobody has assigned:
    on most platforms it is administratively up and, on a switch, in the
    default VLAN.  Reported once with a count and a sample, because the
    remediation -- shut down what is not in use -- is one decision about the
    set, not a decision per port.

    Nipper `TNA-INTR-0002`.  That definition only matches a switch.  A firewall
    port is declared rather than left empty, so on every firewall in the corpus
    this check saw `configured` set on all of them and never fired -- 17 devices
    where Nipper reported unused ports and FRR reported none.  An enabled
    firewall port with no address and no zone carries no traffic and is the same
    finding.

    Three kinds of address-less port are **not** unused and are excluded, each
    verified on a real export rather than assumed:

    * a member of an aggregate -- the aggregate holds the address and the zone,
      not the member.  Four of seven apparently idle ports on ``PA-EDGE-01``
      were members of ``ae4`` and ``ae6``;
    * a port whose role is to have no address: ``tap``, ``ha``, ``log-card``,
      ``virtual-wire``, ``decrypt-mirror``.  Two more of those seven were tap
      ports;
    * a sub-interface, which is reported through its parent.

    Of the seven, one was genuinely idle.  Reporting all seven would have been
    a false positive rate of 86% on the first device it ran against.
    """

    id = "FRR-INTF-003"
    scope = "device"

    #: Interface roles that are address-less by design.
    _ADDRESSLESS_BY_ROLE = {"tap", "ha", "log-card", "virtual-wire", "decrypt-mirror"}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        unconfigured = [
            interface
            for interface in model.interfaces
            if not interface.configured and interface.enabled
        ]
        # What the rest of the configuration points at. FortiOS rules name
        # interfaces directly, and its parser gives a port with no zone
        # membership a zone of its own name -- so "has a zone" said nothing
        # there, and 27 idle ports on a FortiGate went unreported. A port is
        # idle only if nothing references it either.
        referenced = {
            name.lower()
            for policy in model.security_policies
            for name in (*policy.source_zones, *policy.destination_zones, policy.attached_interface or "")
            if name
        }
        referenced |= {route.interface.lower() for route in model.routes if route.interface}
        referenced |= {interface.parent_interface.lower() for interface in model.interfaces if interface.parent_interface}
        unconfigured += [
            interface
            for interface in model.interfaces
            if interface.configured
            and interface.enabled
            and not interface.ip_address
            and not interface.network_prefixes
            and (not interface.zone or interface.zone == interface.name)
            and interface.name.lower() not in referenced
            # An aggregate member or a sub-interface is addressed by its parent.
            and not interface.parent_interface
            # A layer-2 switch port carries VLAN traffic and never has an
            # address: judging it by one would report every access port on a
            # switch as unused.
            and not interface.switchport_mode
            and interface.vlan_id is None
            and (interface.interface_type or "physical") not in self._ADDRESSLESS_BY_ROLE
            and (interface.interface_type or "physical") not in {"logical", "vlan"}
        ]
        if not unconfigured:
            return []
        sample = ", ".join(interface.name for interface in unconfigured[:5])
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="interfaces.configured",
                        detail=f"{len(unconfigured)} interface(s) are not shut down although they have "
                        f"no address and no rule, route, VLAN or aggregate uses them (for example {sample}).",
                    )
                ],
                title_values={"count": str(len(unconfigured))},
            )
        ]


class PortFastWithoutBpduGuardCheck(DeterministicCheck):
    id = "FRR-L2-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if not interface.portfast_enabled or interface.bpdu_guard_enabled:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}.portfast_enabled",
                            detail="PortFast is enabled and neither the port nor a global "
                            "'spanning-tree portfast bpduguard default' enables BPDU Guard.",
                        )
                    ],
                    title_values={"interface": interface.name},
                    target_values=self.interface_target(interface),
                )
            )
        return findings


class OspfLsaLimitCheck(DeterministicCheck):
    """Nipper `TNA-ROUT-0031`."""

    id = "FRR-ROUTE-003"
    _NO_LSA_LIMIT = {FirewallVendor.ARUBA}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.ospf.enabled or model.ospf.lsa_limit is not None:
            return []
        # ArubaOS-Switch and AOS-CX offer no link-state database limit, so the
        # finding would have no remediation on them.
        if model.vendor in self._NO_LSA_LIMIT:
            return []
        instances = ", ".join(model.ospf.instances) or "OSPF"
        declared = model.ospf.lsa_limit_declared
        # A limit that exists and is switched off is a different remediation
        # from having none: one command enables what is already written.
        detail = (
            f"{instances} declares a link-state database maximum of {declared} but the "
            "overflow handling that applies it is disabled, so no limit is in force"
            if declared is not None
            else f"{instances} is configured with no link-state database maximum"
        )
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="ospf.lsa_limit",
                        detail=detail,
                        config_anchor=["set database-overflow", "set database-overflow-max-lsas", "max-lsa"],
                    )
                ],
            )
        ]


class EnabledInterfaceWithoutZoneCheck(DeterministicCheck):
    id = "FRR-INTF-001"

    #: Platforms that have no security-zone construct at all.  On a Cisco
    #: switch or router an interface is placed in a VRF and filtered with an
    #: access group; there is nothing an operator could configure to clear this
    #: finding, so reporting it turned one real Nexus export into 105 low
    #: findings that no remediation exists for.  A firewall vendor that failed
    #: to parse its zones is a different case and still reports.
    _ZONELESS_VENDORS = {
        FirewallVendor.CISCO_IOS,
        FirewallVendor.ARISTA_EOS,
        FirewallVendor.HUAWEI_VRP,
        FirewallVendor.ARUBA,
        FirewallVendor.JUNIPER_JUNOS,
    }

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        # A Huawei USG runs VRP and does have zones; only a zoneless export is exempt.
        if not self.enabled or (model.vendor in self._ZONELESS_VENDORS and not model.zones):
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if is_layer2_port(interface):
                continue
            if interface.enabled and not interface.zone:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{interface.name}",
                        evidence=[Evidence(location=f"interfaces.{interface.name}.zone", detail="No zone extracted")],
                        target_values=self.interface_target(interface),
                    )
                )
        return findings


class InterfaceMissingIpCheck(DeterministicCheck):
    id = "FRR-INTF-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        # A trunk parent (``interface Port-channel1`` with ``no ip address``
        # under ``Port-channel1.40``, ``.80``...) carries tagged VLANs; the
        # addresses belong on its sub-interfaces, so an address on the parent
        # would be the misconfiguration, not its absence.
        carriers = {iface.parent_interface.lower() for iface in model.interfaces if iface.parent_interface}
        carriers |= {iface.name.rsplit(".", 1)[0].lower() for iface in model.interfaces if "." in iface.name}
        for interface in model.interfaces:
            if is_layer2_port(interface):
                continue
            if interface.name.lower() in carriers:
                continue
            # An ``interface`` block with no body is a port that was never
            # configured.  It has no address because nothing was asked of it,
            # which ``FRR-INTF-003`` reports once for the device rather than
            # once per port.
            if not interface.configured:
                continue
            if interface.enabled and not interface.ip_address:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{interface.name}",
                        evidence=[Evidence(location=f"interfaces.{interface.name}.ip_address", detail="No IP address extracted")],
                        target_values=self.interface_target(interface),
                    )
                )
        return findings


class DefaultRouteReviewCheck(DeterministicCheck):
    id = "FRR-ROUTE-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for index, route in enumerate(model.routes, start=1):
            if route.destination in {"0.0.0.0/0", "0.0.0.0 0.0.0.0", "default"}:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{index}",
                        evidence=[
                            Evidence(
                                location=f"routes.{route.destination}",
                                detail=f"{route.destination} via {route.gateway} {route.interface or ''}".strip(),
                            )
                        ],
                        target_values={"interface_name": route.interface},
                    )
                )
        return findings


class RouteMissingInterfaceCheck(DeterministicCheck):
    id = "FRR-ROUTE-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for index, route in enumerate(model.routes, start=1):
            if not route.interface:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{index}",
                        evidence=[
                            Evidence(
                                location=f"routes.{route.destination}",
                                detail=f"{route.destination} via {route.gateway}",
                            )
                        ],
                    )
                )
        return findings


class VlanBindingGapCheck(DeterministicCheck):
    id = "FRR-VLAN-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if not interface.enabled or interface.vlan_id is None or is_layer2_port(interface):
                continue
            # Only an enabled rule binds a segment. A VLAN whose sole policy is
            # disabled has no security binding, so counting the dormant rule
            # here suppressed the very finding this control exists to raise --
            # the opposite direction to every other disabled-rule exclusion.
            bound = any(
                policy.attached_interface == interface.name
                or interface.name in [*policy.source_zones, *policy.destination_zones]
                or (
                    interface.zone
                    and interface.zone in [*policy.source_zones, *policy.destination_zones]
                )
                for policy in model.security_policies
                if not policy.disabled
            )
            gaps = []
            if not interface.zone:
                gaps.append("zone")
            if not interface.ip_address:
                gaps.append("IP address")
            if not bound:
                gaps.append("security-policy binding")
            if not gaps:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    title_values={"gaps": _join(gaps), "interface": interface.name},
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}",
                            detail=f"VLAN {interface.vlan_id}; missing {', '.join(gaps)}",
                        )
                    ],
                    target_values={
                        "vlan_id": interface.vlan_id,
                        "interface_name": interface.name,
                        "zone": interface.zone,
                        "attribution_confidence": "confirmed",
                    },
                )
            )
        return findings


class BroadInterVlanAccessCheck(DeterministicCheck):
    id = "FRR-VLAN-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        vlan_by_zone: dict[str, int] = {}
        # A VLAN that is the internet uplink is the edge, not a segment: a perimeter FTD's VLAN 666 turned
        # every inbound publish and outbound rule into "inter-VLAN" findings
        # that restated FRR-POLICY-006/007/015 at a higher severity.
        # Only an interface the hardening reader found internet-facing (public
        # address, or the default route's egress with one). A core firewall's
        # private link to its perimeter stays a segment.
        # Scoped to ASA/FTD, where it was verified; other vendors keep their
        # results unchanged.
        vendor = getattr(model.vendor, "value", model.vendor)
        uplinks = (
            {name.lower() for name in model.hardening.internet_zones}
            if vendor in {"cisco_asa", "cisco_firepower"} else set()
        )
        for interface in model.interfaces:
            if interface.vlan_id is None:
                continue
            if interface.name.lower() in uplinks or (interface.zone or "").lower() in uplinks:
                continue
            vlan_by_zone[interface.name.lower()] = interface.vlan_id
            if interface.zone:
                vlan_by_zone[interface.zone.lower()] = interface.vlan_id
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            source_vlans = {
                vlan_by_zone[zone.lower()]
                for zone in policy.source_zones
                if zone.lower() in vlan_by_zone
            }
            destination_vlans = {
                vlan_by_zone[zone.lower()]
                for zone in policy.destination_zones
                if zone.lower() in vlan_by_zone
            }
            if not source_vlans or not destination_vlans or source_vlans == destination_vlans:
                continue
            broad = any(
                not values
                or any(value.lower() in {"any", "all", "0.0.0.0/0"} or is_negated(value) for value in values)
                for values in (policy.sources, policy.destinations, policy.services)
            )
            if not broad:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=(
                                f"Broad inter-VLAN path {sorted(source_vlans)} -> "
                                f"{sorted(destination_vlans)}. {describe_policy(policy)}"
                            ),
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values={
                        "vlan_id": next(iter(source_vlans)) if len(source_vlans) == 1 else None,
                        "interface_name": policy.attached_interface,
                        "zone": " -> ".join([*policy.source_zones, *policy.destination_zones]),
                        "rulebase_name": policy.rulebase_name,
                        "policy_sequence": policy.sequence,
                        "direction": policy.direction,
                        "attribution_confidence": "confirmed",
                    },
                )
            )
        return findings


class VlanManagementExposureCheck(DeterministicCheck):
    id = "FRR-VLAN-003"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            services = sorted({service.lower() for service in interface.management_services})
            zone = (interface.zone or "").lower()
            if (
                interface.vlan_id is None
                or not services
                or any(marker in zone for marker in ("mgmt", "manage", "oob"))
            ):
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}.management_services",
                            detail=(
                                f"VLAN {interface.vlan_id}, zone "
                                f"{interface.zone or 'unassigned'}: {', '.join(services)}"
                            ),
                        )
                    ],
                    target_values={
                        "vlan_id": interface.vlan_id,
                        "interface_name": interface.name,
                        "zone": interface.zone,
                        "attribution_confidence": "confirmed",
                    },
                )
            )
        return findings
