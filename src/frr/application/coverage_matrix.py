from frr.domain.common_model import CommonFirewallModel, FirewallVendor
from frr.domain.findings import CoverageMatrix, CoverageMatrixItem
from frr.application.text import plural


ALL_SUPPORTED_VENDORS = [vendor.value for vendor in FirewallVendor if vendor != FirewallVendor.UNKNOWN]


class CoverageMatrixBuilder:
    def build(
        self,
        contexts: list[CommonFirewallModel],
        custom_check_count: int = 0,
    ) -> CoverageMatrix:
        items = [
            self._item(
                "Vendor detection and inventory",
                "automated" if contexts else "not_supported",
                "Automated",
                f"{len(contexts)} review target(s) normalized.",
                "Confirm parser selected the correct platform for unusual exports.",
            ),
            self._item(
                "Security policy review",
                "automated" if self._count(contexts, "security_policies") else "partial",
                "Automated when policies are extracted",
                f"{plural(self._count(contexts, 'security_policies'), 'policy record')} extracted.",
                "Validate business purpose, ownership, expiry, and change-ticket approval.",
            ),
            self._item(
                "Object and group expansion",
                "partial" if self._count(contexts, "address_objects") or self._count(contexts, "object_groups") else "manual",
                "Partially automated",
                f"{self._count(contexts, 'address_objects')} address object(s), {self._count(contexts, 'object_groups')} group(s).",
                "Nested groups, external identity objects, and dynamic feeds may require manual validation.",
            ),
            self._item(
                "NAT review",
                "partial" if self._count(contexts, "nat_policies") else "manual",
                "Partially automated",
                f"{plural(self._count(contexts, 'nat_policies'), 'NAT record')} extracted.",
                "Confirm exposure path, public IP ownership, and application justification.",
            ),
            self._item(
                "VPN configuration and crypto",
                "automated" if self._count(contexts, "vpn_configuration") or any(self._has_vpn_crypto(context) for context in contexts) else "partial",
                "Automated where VPN evidence is parsed",
                f"{plural(self._count(contexts, 'vpn_configuration'), 'VPN record')} extracted.",
                "Validate peer ownership, tunnel purpose, split tunneling, and accepted crypto exceptions.",
            ),
            self._item(
                "Management access",
                "automated" if any(context.management_services or context.management_access.allowed_sources for context in contexts) else "partial",
                "Automated where management-plane evidence is parsed",
                self._management_basis(contexts),
                "Confirm approved admin networks and out-of-band management design.",
            ),
            self._item(
                "SNMP",
                "automated" if any(context.snmp.enabled or context.snmp.communities or context.snmp.versions for context in contexts) else "partial",
                "Automated where SNMP evidence is parsed",
                self._snmp_basis(contexts),
                "Confirm monitoring platform, SNMPv3 users/views, and exception approvals.",
            ),
            self._item(
                "NTP",
                "automated" if any(context.ntp.enabled or context.ntp.servers for context in contexts) else "partial",
                "Automated where NTP evidence is parsed",
                f"{sum(len(context.ntp.servers) for context in contexts)} NTP server reference(s).",
                "Confirm approved time sources and authentication requirements.",
            ),
            self._item(
                "AAA",
                "automated" if any(context.aaa.radius_servers or context.aaa.tacacs_servers for context in contexts) else "partial",
                "Automated where AAA evidence is parsed",
                self._aaa_basis(contexts),
                "Confirm fallback accounts, MFA, break-glass process, and user lifecycle controls.",
            ),
            self._item(
                "Logging",
                "automated" if any(context.logging.enabled for context in contexts) else "partial",
                "Automated where logging evidence is parsed",
                "Central logging detected." if any(context.logging.enabled for context in contexts) else "Central logging destination not confirmed.",
                "Confirm SIEM ingestion, retention, alerting, and clock synchronization.",
            ),
            self._item(
                "Routing",
                "partial" if self._count(contexts, "routes") else "manual",
                "Partially automated",
                f"{plural(self._count(contexts, 'routes'), 'route record')} extracted.",
                "Confirm routing intent, asymmetric paths, and upstream/downstream controls.",
            ),
            self._item(
                "High availability",
                "automated" if any(context.high_availability.enabled for context in contexts) else "partial",
                "Automated where HA evidence is parsed",
                "HA detected." if any(context.high_availability.enabled for context in contexts) else "HA not detected or not parsed.",
                "Confirm failover testing, state sync, and maintenance process.",
            ),
            self._item(
                "Certificates",
                "partial" if self._count(contexts, "certificates") else "manual",
                "Partially automated",
                f"{self._count(contexts, 'certificates')} certificate reference(s) extracted.",
                "Confirm trust chain, private-key handling, and renewal ownership.",
            ),
            self._item(
                "Vulnerability and advisory lookup",
                "automated" if any(context.os_version for context in contexts) else "partial",
                "Automated when OS/product version is extracted",
                self._version_basis(contexts),
                "Confirm exact build, hotfix level, enabled vulnerable features, and vendor remediation.",
            ),
            self._item(
                "Benchmark and standard mapping",
                "automated",
                "Automated mapping to active FICORE benchmark profiles",
                "FICORE benchmark catalog applied during every review.",
                "Treat mappings as directional unless official packages are imported and assessor-reviewed.",
            ),
            self._item(
                "Custom checklist",
                "automated" if custom_check_count else "manual",
                "Automated when a custom checklist is uploaded",
                f"{custom_check_count} custom checklist item(s) evaluated.",
                "Upload project/client checklist for manual controls not covered by FICORE rules.",
            ),
            self._item(
                "Raw config proof",
                "partial",
                "Partially automated",
                "Findings include raw config line proof where a safe match is found.",
                "Review findings without raw proof against the original configuration.",
            ),
        ]
        counts: dict[str, int] = {}
        for item in items:
            counts[item.status] = counts.get(item.status, 0) + 1
        return CoverageMatrix(items=items, status_counts=counts)

    def _item(
        self,
        area: str,
        status: str,
        automation_level: str,
        evidence_basis: str,
        manual_review: str,
    ) -> CoverageMatrixItem:
        return CoverageMatrixItem(
            area=area,
            status=status,
            automation_level=automation_level,
            evidence_basis=evidence_basis,
            manual_review=manual_review,
            supported_vendors=ALL_SUPPORTED_VENDORS,
        )

    def _count(self, contexts: list[CommonFirewallModel], field_name: str) -> int:
        return sum(len(getattr(context, field_name, [])) for context in contexts)

    def _has_vpn_crypto(self, context: CommonFirewallModel) -> bool:
        crypto = context.vpn_crypto
        return any(
            [
                crypto.ike_version,
                crypto.phase1_encryption,
                crypto.phase1_hash,
                crypto.phase1_dh_group,
                crypto.phase2_encryption,
                crypto.phase2_hash,
                crypto.pfs_enabled is not None,
            ]
        )

    def _management_basis(self, contexts: list[CommonFirewallModel]) -> str:
        services = sorted({service for context in contexts for service in context.management_services})
        sources = sum(len(context.management_access.allowed_sources) for context in contexts)
        return f"Services: {', '.join(services) if services else 'not confirmed'}; restricted source reference(s): {sources}."

    def _snmp_basis(self, contexts: list[CommonFirewallModel]) -> str:
        versions = sorted({version for context in contexts for version in context.snmp.versions})
        communities = sum(len(context.snmp.communities) for context in contexts)
        return f"Versions: {', '.join(versions) if versions else 'not confirmed'}; community reference(s): {communities}."

    def _aaa_basis(self, contexts: list[CommonFirewallModel]) -> str:
        radius = sum(len(context.aaa.radius_servers) for context in contexts)
        tacacs = sum(len(context.aaa.tacacs_servers) for context in contexts)
        return f"RADIUS server(s): {radius}; TACACS+ server(s): {tacacs}."

    def _version_basis(self, contexts: list[CommonFirewallModel]) -> str:
        versions = [
            " ".join(part for part in [context.os_name, context.os_version] if part)
            for context in contexts
            if context.os_version
        ]
        return ", ".join(versions) if versions else "OS/product version not extracted."
