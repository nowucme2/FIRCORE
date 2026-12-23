"""Address and service object hygiene."""

import ipaddress
import re

from frr.application.checks.base import DeterministicCheck
from frr.domain.common_model import CommonFirewallModel, FirewallVendor, is_ftd
from frr.domain.findings import Evidence, Finding


class BroadServiceObjectCheck(DeterministicCheck):
    id = "FRR-SERVICE-001"

    _BROAD_PORTS = {"any", "1-65535", "0-65535", "all"}
    #: The spelling that means "any IP protocol". Measured over the export
    #: corpus: `ip` appears on 475 service objects and is the FortiOS `ALL`;
    #: `ipv4` never appears; `ipv6` appears once, on an SFOS object named
    #: `IPv6_Over_IPv4` whose `<ProtocolName>IPv6</ProtocolName>` is IP
    #: protocol 41 -- the same thing 24 other objects write as the number.
    #: Reading it as "every protocol" inverted its meaning.
    _IP_PROTOCOLS = {"ip"}
    #: An IP-layer service with no protocol number restricts nothing at all.
    #: `protocol-number 0` is how FortiOS writes that, and a service object
    #: named for the ports it does not actually limit (`TCP-35000-50001`
    #: defined as `set protocol IP`) is the case worth catching.
    _UNRESTRICTED_PROTOCOL_NUMBERS = {"", "0", "any", "all"}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        used_by = self._rule_usage(model)
        for service in model.service_objects:
            port = (service.port or "").lower()
            unrestricted = self._is_unrestricted_ip(service)
            if port not in self._BROAD_PORTS and not unrestricted:
                continue
            # Two different conditions shared one sentence: an object defined as
            # `set protocol IP` has no port range at all, while the title said
            # "wide port range" and the evidence beside it said "no port
            # restriction". Each now states what it is.
            scope = "every protocol and every port" if unrestricted else "every port"
            rules = used_by.get(service.name.lower(), 0)
            definition = (
                f"protocol {service.protocol} with no port range"
                if unrestricted
                else f"{service.protocol} ports {service.port}"
            )
            # The object alone is not the risk -- `ALL` ships with the platform.
            # The number of rules pointing at it is what makes it actionable.
            #
            # Silence when the count is zero, never "no rule uses it": a parser
            # may resolve the reference before this sees it. FortiOS normalises
            # `set service "ALL"` to `any`, so the literal name is absent from
            # every policy while 159 rules on one export use the object.
            usage = f"{rules} rule{'' if rules == 1 else 's'} name it" if rules else ""
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{service.name}",
                    title_values={"service_name": service.name, "scope": scope},
                    target_values={
                        "description": (
                            f"The service object {service.name} is defined as {definition}, "
                            f"so it matches {scope}."
                            + (f" {usage}." if usage else "")
                        )
                    },
                    evidence=[
                        Evidence(
                            location=f"service_objects.{service.name}",
                            detail=f"{service.name}: {definition}" + (f"; {usage}" if usage else ""),
                            config_anchor=[
                                f'edit "{service.name}"',
                                "set tcp-portrange", "set udp-portrange",
                                "set sctp-portrange", "set protocol-number",
                                "set protocol",
                            ],
                        )
                    ],
                )
            )
        return findings

    @staticmethod
    def _rule_usage(model: CommonFirewallModel) -> dict[str, int]:
        """How many rules name each service object."""
        counts: dict[str, int] = {}
        for policy in model.security_policies:
            for service in policy.services or []:
                key = (service or "").strip().strip('"').lower()
                if key:
                    counts[key] = counts.get(key, 0) + 1
        return counts

    def _is_unrestricted_ip(self, service) -> bool:
        return (
            service.protocol.lower() in self._IP_PROTOCOLS
            and (service.port or "").lower() in self._UNRESTRICTED_PROTOCOL_NUMBERS
        )


class _ObjectReferenceCheck(DeterministicCheck):
    """Shared reference index for the two address-object hygiene controls."""

    #: Objects every FortiOS device ships with. They exist whether or not an
    #: operator ever uses them, so reporting them as unused is noise.
    VENDOR_DEFAULT_OBJECTS = frozenset(
        {
            "all",
            "none",
            "fabric_device",
            "firewall_auth_portal_address",
            "sslvpn_tunnel_addr1",
            "sslvpn_tunnel_ipv6_addr1",
            "metadata-server",
            "google-play",
            "gmail.com",
            "wildcard.google.com",
            "wildcard.dropbox.com",
            "login.microsoft.com",
            "login.microsoftonline.com",
            "login.windows.net",
            "autoupdate.opera.com",
            "swscan.apple.com",
            "update.microsoft.com",
            # PAN-OS ships these external dynamic lists inside the OS. A rule
            # may name one and no export ever defines it, so every Palo Alto
            # using them reported undefined address references.
            "panw-bulletproof-ip-list",
            "panw-highrisk-ip-list",
            "panw-known-ip-list",
            "panw-torexit-ip-list",
            # Firepower system objects: present in every FTD export whether or
            # not a rule uses them, and not deletable.
            "any-ipv4",
            "any-ipv6",
            "ipv4-private-10.0.0.0-8",
            "ipv4-private-172.16.0.0-12",
            "ipv4-private-192.168.0.0-16",
            "ipv4-private-all-rfc1918",
            "ipv4-link-local",
            "ipv4-multicast",
            "ipv4-benchmark-tests",
            "ipv6-ipv4-mapped",
            "ipv6-link-local",
            "ipv6-private-unique-local-addresses",
            "ipv6-to-ipv4-relay-anycast",
        }
    )

    KEYWORDS = frozenset({"any", "all", "none", ""})

    #: Platforms that define an address macro per interface. Restricted to
    #: these deliberately: on SFOS an object named after an interface
    #: (``SPECIAL_DMZ`` on one real export) is operator configuration that
    #: happens to reuse the name, and excusing it would hide real dead config.
    _INTERFACE_MACRO_VENDORS = frozenset({FirewallVendor.PFSENSE, FirewallVendor.OPNSENSE})

    def _interface_macro_names(self, model: CommonFirewallModel) -> set[str]:
        """Names the platform defines for an interface rather than the operator.

        A pf front-end gives every assigned interface a ``lan``/``lanip`` pair
        of address macros. They exist because the interface exists, so an
        unreferenced one is not dead configuration an operator left behind --
        the same reason the FortiOS built-ins above are excluded.
        """
        if model.vendor not in self._INTERFACE_MACRO_VENDORS:
            return set()
        names: set[str] = set()
        for interface in model.interfaces:
            name = self._clean(interface.name)
            if name:
                names.update({name, f"{name}ip"})
        return names

    def _referenced_names(self, model: CommonFirewallModel) -> set[str]:
        """Every name the configuration points at, from any referencing site."""
        names: set[str] = set()
        for policy in model.security_policies:
            names.update(self._clean(value) for value in [*policy.sources, *policy.destinations])
        for policy in model.nat_policies:
            for value in (
                policy.source,
                policy.destination,
                policy.translated_source,
                policy.translated_destination,
            ):
                if value:
                    names.add(self._clean(str(value)))
        for group in model.object_groups:
            names.update(self._clean(member) for member in group.members)
        return {name for name in names if name}

    def _clean(self, value: str) -> str:
        return value.strip().strip('"').lower()

    def _is_literal_address(self, value: str) -> bool:
        try:
            ipaddress.ip_network(value, strict=False)
            return True
        except ValueError:
            pass
        # FortiOS and ASA write a network as "address netmask" rather than CIDR.
        parts = value.split()
        if len(parts) == 2:
            try:
                ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)
                return True
            except ValueError:
                pass
        if "-" in value:
            start, _, end = value.partition("-")
            try:
                ipaddress.ip_address(start.strip())
                ipaddress.ip_address(end.strip())
                return True
            except ValueError:
                pass
        return bool(re.match(r"^[\w.*-]+\.[a-z]{2,}$", value, re.I))


class UnusedAddressObjectCheck(_ObjectReferenceCheck):
    """Report address objects that nothing in the configuration references.

    Reported once per context rather than once per object: a real chassis
    carries hundreds of them, and a finding per object would bury every other
    result in the report.
    """

    id = "FRR-OBJECT-001"
    model_form = "raw"

    #: Names per evidence entry. Every unused object is listed, because the list
    #: is what the client is asked to clean up; past this many it continues in
    #: further entries, so no single one becomes unreadable in a report.
    ENTRY_SIZE = 50

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        # Without a rulebase there is nothing to be referenced from, so every
        # object would look unused. That says nothing about the device.
        if not self.enabled or not model.address_objects or not model.security_policies:
            return []
        unused = self.unused(model)
        if not unused:
            return []
        context = model.context_name or model.device_name or "this device"
        return [
            self.finding(
                finding_id=f"{self.id}:{context}",
                evidence=self._evidence(model, unused),
                title_values={"context": context, "count": str(len(unused))},
                target_values={"attribution_confidence": "confirmed"},
            )
        ]

    def _evidence(self, model: CommonFirewallModel, unused: list) -> list[Evidence]:
        total = len(unused)
        details = []
        for start in range(0, total, self.ENTRY_SIZE):
            chunk = unused[start : start + self.ENTRY_SIZE]
            names = ", ".join(f"{item.name} = {item.value}" for item in chunk)
            last = start + len(chunk)
            if start:
                details.append(f"Unused address objects {start + 1} to {last} of {total}: {names}.")
                continue
            more = f" (1 to {last} of {total}; the rest are listed below)" if total > last else ""
            details.append(
                f"{total} of {len(model.address_objects)} address objects are "
                f"referenced by no policy, NAT rule or group{more}: {names}."
            )
        routed = self._routed(model, unused)
        for start in range(0, len(routed), self.ENTRY_SIZE):
            chunk = routed[start : start + self.ENTRY_SIZE]
            details.append(
                "Check before removing. These have the same address as a static route or its gateway, "
                "and an FTD export shows routes by address only, so a route may still use the object: "
                f"{', '.join(item.name for item in chunk)}."
            )
        return [Evidence(location="address_objects", detail=detail) for detail in details]

    @staticmethod
    def _routed(model: CommonFirewallModel, unused: list) -> list:
        """Unused objects whose address a static route carries, on FTD only.

        The manager builds an FTD route from network objects and deploys the
        bare address, so the export cannot show that the object is in use.
        """
        if not is_ftd(model.device_type):
            return []

        def network(value: str | None):
            try:
                return ipaddress.ip_network("/".join((value or "").split()), strict=False)
            except ValueError:
                return None

        carried = {network(value) for route in model.routes for value in (route.destination, route.gateway)}
        carried.discard(None)
        return [item for item in unused if network(item.value) in carried]

    def unused(self, model: CommonFirewallModel) -> list:
        """The address objects nothing references; shared with the Relationships view."""
        if not model.security_policies:
            return []
        referenced = self._referenced_names(model)
        platform_defined = self._interface_macro_names(model)
        return [
            item
            for item in model.address_objects
            if self._clean(item.name) not in referenced
            and self._clean(item.name) not in self.VENDOR_DEFAULT_OBJECTS
            and self._clean(item.name) not in platform_defined
        ]


class UndefinedAddressReferenceCheck(_ObjectReferenceCheck):
    """Report policy references that resolve to no object, group or address.

    This is the signal that a rule's real scope is unknown. It catches a
    decommissioned object still named by a rule, and it catches a parser or
    export gap: when a whole class of object definition is missing, every rule
    that names one lands here.
    """

    id = "FRR-OBJECT-002"
    model_form = "raw"

    SAMPLE_SIZE = 12

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.security_policies:
            return []
        undefined = self.undefined(model)
        if not undefined:
            return []
        shown = sorted(undefined)[: self.SAMPLE_SIZE]
        detail = ", ".join(f"{name} (used by {len(undefined[name])} rule{'' if len(undefined[name]) == 1 else 's'})" for name in shown)
        if len(undefined) > len(shown):
            detail += f", and {len(undefined) - len(shown)} more"
        context = model.context_name or model.device_name or "this device"
        return [
            self.finding(
                finding_id=f"{self.id}:{context}",
                evidence=[
                    Evidence(
                        location="security_policies",
                        detail=f"{len(undefined)} referenced name(s) resolve to no address object, "
                        f"group or literal address: {detail}.",
                    )
                ],
                title_values={"context": context, "count": str(len(undefined))},
                target_values={"attribution_confidence": "confirmed"},
            )
        ]

    def undefined(self, model: CommonFirewallModel) -> dict[str, list[str]]:
        """Names rules use that resolve to nothing, with the rules using each."""
        defined = {self._clean(item.name) for item in model.address_objects}
        defined.update(self._clean(group.name) for group in model.object_groups)
        # A FortiGate rule publishing a server names the virtual IP, which the
        # export defines under NAT, not as an address object.
        defined.update(self._clean(nat.name) for nat in model.nat_policies if nat.name)
        defined.update(self._clean(item.name) for item in model.service_objects)
        # An object the platform supplies is defined; it is simply not written
        # into the export.
        defined.update(self.VENDOR_DEFAULT_OBJECTS)
        undefined: dict[str, list[str]] = {}
        for policy in model.security_policies:
            if policy.disabled:
                # A dormant rule's scope being unknown is not a live exposure.
                # FRR-POLICY-019 reports what the rule would do if re-enabled.
                continue
            for value in [*policy.sources, *policy.destinations]:
                # A negated reference names the object after `not:`; an
                # Internet Service is a database entry the vendor supplies.
                if value.lower().startswith("internet-service"):
                    continue
                if value.lower().startswith("not:"):
                    value = value[4:]
                name = self._clean(value)
                if name in self.KEYWORDS or name in defined or self._is_literal_address(name):
                    continue
                # PAN-OS matches a two-letter country code (`CN`, `RU`) as a
                # built-in region. Read as an undefined object, all 51 names
                # on one real export were reported missing.
                if model.vendor == FirewallVendor.PALO_ALTO and re.fullmatch(r"[A-Z]{2}", value.strip().strip('"')):
                    continue
                undefined.setdefault(value.strip().strip('"'), []).append(policy.name)
        return undefined
