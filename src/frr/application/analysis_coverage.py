from frr.application.text import plural
from frr.domain.common_model import CommonFirewallModel, FirewallVendor, ParsedFirewallInventory
from frr.domain.findings import AnalysisCoverage, AnalysisCoverageArea

EXPORT_GUIDANCE = {
    FirewallVendor.CISCO_ASA: "Provide the complete 'show running-config' output, including interfaces, access-groups, objects, NAT and routes.",
    FirewallVendor.CISCO_IOS: "Provide the complete 'show running-config' output, including interface switchport settings, spanning-tree defaults, access lists and their access-group/access-class bindings.",
    FirewallVendor.CISCO_FIREPOWER: "Export interface/security-zone configuration and the deployed access-control policy from FMC/FTD.",
    FirewallVendor.FORTINET: "Provide 'show full-configuration' for every VDOM, including interfaces, policies, objects, routers and system settings.",
    FirewallVendor.PALO_ALTO: "Provide a complete PAN-OS set-format configuration or full running-config XML, including device and every vsys.",
    FirewallVendor.JUNIPER_SRX: "Provide 'show configuration | display set' including interfaces, zones, policies, NAT and routing instances.",
    FirewallVendor.CHECK_POINT: "Provide gateway interface/topology data and Management API exports for packages, layers, rules and objects.",
    FirewallVendor.SOPHOS: "Provide the complete Sophos Firewall XML export with interfaces, zones, objects and firewall rules.",
    FirewallVendor.SONICWALL: "Provide a complete SonicOS configuration export containing interfaces, zones, objects, NAT and access rules.",
    FirewallVendor.PFSENSE: "Provide the full config.xml plus generated PF rules when interface and floating-rule direction must be proven.",
    FirewallVendor.OPNSENSE: "Provide the full config.xml plus generated PF rules when interface and floating-rule direction must be proven.",
    FirewallVendor.ARISTA_EOS: "Provide the complete 'show running-config' output, including interfaces, VLANs, spanning-tree, access lists, routing protocols and management settings.",
    FirewallVendor.HUAWEI_VRP: "Provide the complete 'display current-configuration' output, including interfaces, VLANs, STP, ACLs, routing protocols, AAA and management settings.",
    FirewallVendor.ARUBA: "Provide the complete 'show running-config' output (ArubaOS-Switch / ProCurve or AOS-CX), including VLANs, interfaces, spanning-tree, DHCP snooping, ACLs and management settings.",
    FirewallVendor.JUNIPER_JUNOS: "Provide 'show configuration | display set' including interfaces, VLANs, protocols (OSPF, BGP, RSTP), firewall filters and system settings.",
    FirewallVendor.UNKNOWN: "Provide a complete, unredacted vendor configuration export and identify the firewall vendor and software version.",
}

UNSUPPORTED = {
    FirewallVendor.PALO_ALTO: [
        "Complete PAN-OS XML schema coverage, including every policy type and security-profile setting",
        "Live session behaviour, rule hit counts, dynamic routing state and current external/dynamic address-list membership",
    ],
    FirewallVendor.JUNIPER_SRX: ["All hierarchical configuration variants", "Complete routing-instance path simulation"],
    FirewallVendor.CHECK_POINT: ["Management API package/layer semantics without API export", "Anti-spoofing topology without gateway data"],
    FirewallVendor.CISCO_FIREPOWER: ["FMC deployment metadata without FMC export", "Complete nested API/JSON schema coverage"],
    FirewallVendor.SOPHOS: ["Every firmware-specific XML tag variant"],
    FirewallVendor.SONICWALL: ["Every firmware-specific export variant"],
    FirewallVendor.PFSENSE: [
        "Floating quick-rule ordering without generated PF rules",
        "IPv6 networks delegated by track6, which the export states by reference only",
        "Firmware version, which config.xml does not carry",
    ],
    # The Firewall plugin rulebase is read; what remains out of reach is the
    # evaluation order between it and any legacy rule, which only the
    # generated ruleset shows.
    FirewallVendor.OPNSENSE: [
        "Ordering between plugin and legacy rules without generated PF rules",
        "Policy schemas added by third-party plugins",
        "IPv6 networks delegated by track6, which the export states by reference only",
        "Firmware version, which config.xml does not carry",
    ],
}


class AnalysisCoverageBuilder:
    def build(self, inventory: ParsedFirewallInventory, config_text: str) -> AnalysisCoverage:
        contexts = inventory.contexts or [inventory.primary]
        counts = self._counts(contexts)
        areas = [
            self._area("Vendor identification", inventory.vendor != FirewallVendor.UNKNOWN, 10, f"Detected {inventory.vendor.value}.", "Vendor could not be identified."),
            self._area("Software version", bool(inventory.os_version or any(item.os_version for item in contexts)), 5, "Software version extracted.", "Software version was not extracted; vulnerability matching may be incomplete."),
            self._area("Interfaces", counts["interfaces"] > 0, 10, f"{counts['interfaces']} interface(s) extracted.", "No interfaces were extracted."),
            self._area("VLAN topology", counts["vlans"] > 0, 10, f"{counts['vlans']} VLAN interface(s) normalized.", "No VLAN IDs were extracted; VLAN-specific conclusions require manual validation."),
            self._area("Zones", counts["zones"] > 0, 10, f"{counts['zones']} zone(s) extracted.", "No zones were extracted; inter-zone attribution may be incomplete."),
            self._area("Security policies", counts["policies"] > 0, 20, f"{plural(counts['policies'], 'security policy rule')} extracted.", "No security policies were extracted; absence of findings does not prove that the rulebase is secure."),
            self._ratio_area("Policy bindings", counts["bound_policies"], counts["policies"], 10),
            self._area("Objects and services", counts["objects"] > 0, 10, f"{counts['objects']} object/group/service definition(s) extracted.", "No reusable objects or service definitions were extracted; rule expansion may be incomplete."),
            self._area("NAT and routing", counts["nat_routes"] > 0, 10, f"{plural(counts['nat_routes'], 'NAT/route record')} extracted.", "No NAT or route evidence was extracted; end-to-end reachability is not proven."),
            self._area("Management plane", counts["management_signals"] > 0, 5, f"{counts['management_signals']} management-plane signal(s) extracted.", "Limited management-plane configuration was extracted."),
        ]
        score = sum(item.score for item in areas)
        confidence, status = ("high", "strong-evidence") if score >= 80 else ("moderate", "partial-evidence") if score >= 50 else ("limited", "limited-evidence")
        gaps = [item.gap for item in areas if item.gap]
        recommendations = [EXPORT_GUIDANCE[inventory.vendor]]
        unsupported = list(UNSUPPORTED.get(inventory.vendor, []))
        if any(context.context_type in {"device-group", "template"} for context in contexts):
            unsupported.extend([
                "Panorama template/template-stack merging, variables and per-device local overrides are not resolved",
                "Per-firewall rule targets, schedules and App-ID/User-ID runtime matching are not simulated",
                "A device-group policy review does not prove a managed firewall's final deployed configuration or forwarding path",
            ])
            recommendations.append(
                "Include readonly device-group parent metadata in the full Panorama XML backup. "
                "Also review each managed firewall's effective running configuration for network, "
                "template and local override checks; supply operational data for runtime validation."
            )
        if counts["policies"] and counts["bound_policies"] < counts["policies"]:
            recommendations.append("Include rulebase attachment, source/destination zone, interface and direction metadata for every policy.")
        if counts["vlans"] and counts["zones"] == 0:
            recommendations.append("Include VLAN-to-zone or VLAN-to-interface assignments so findings can be attributed to the correct segment.")
        return AnalysisCoverage(
            score=score,
            confidence=confidence,
            status=status,
            detected_format=self._format(config_text),
            summary=f"{score}% deterministic evidence coverage ({confidence} confidence). A missing finding is not a pass where evidence is absent.",
            evidence_counts=counts,
            areas=areas,
            gaps=gaps,
            recommendations=recommendations,
            unsupported_capabilities=unsupported,
        )

    def _counts(self, contexts: list[CommonFirewallModel]) -> dict[str, int]:
        interfaces = [item for context in contexts for item in context.interfaces]
        policies = [item for context in contexts for item in context.security_policies]
        return {
            "review_targets": len(contexts),
            "interfaces": len(interfaces),
            "vlans": len([item for item in interfaces if item.vlan_id is not None]),
            "zones": len({zone for context in contexts for zone in context.zones} | {item.zone for item in interfaces if item.zone}),
            "policies": len(policies),
            "bound_policies": len([item for item in policies if item.source_zones or item.destination_zones or item.attached_interface]),
            "objects": sum(len(item.address_objects) + len(item.service_objects) + len(item.object_groups) for item in contexts),
            "nat_routes": sum(len(item.nat_policies) + len(item.routes) for item in contexts),
            "management_signals": sum(len(item.management_services) + len(item.management_access.allowed_sources) + len(item.ntp.servers) + len(item.snmp.versions) + len(item.aaa.radius_servers) + len(item.aaa.tacacs_servers) for item in contexts),
        }

    def _area(self, name: str, present: bool, weight: int, evidence: str, gap: str) -> AnalysisCoverageArea:
        return AnalysisCoverageArea(area=name, status="covered" if present else "missing", score=weight if present else 0, max_score=weight, evidence=evidence if present else "No supporting evidence extracted.", gap=None if present else gap)

    def _ratio_area(self, name: str, bound: int, total: int, weight: int) -> AnalysisCoverageArea:
        if total == 0:
            return self._area(name, False, weight, "", "Policy binding coverage cannot be assessed because no policies were extracted.")
        score = round(weight * bound / total)
        status = "covered" if bound == total else "partial" if bound else "missing"
        gap = None if bound == total else f"Only {bound} of {total} policies have zone/interface binding evidence."
        return AnalysisCoverageArea(area=name, status=status, score=score, max_score=weight, evidence=f"{bound} of {total} policies have explicit topology binding.", gap=gap)

    def _format(self, text: str) -> str:
        stripped = text.lstrip().lower()
        if stripped.startswith("<"):
            return "XML configuration export"
        if any(line.lstrip().lower().startswith("set ") for line in text.splitlines()):
            return "Set/command format"
        return "CLI/text configuration"
