"""How broad an allow rule is: source, destination, service, port ranges, protocols, notable service categories."""

import re
from types import SimpleNamespace

from frr.application.checks.base import (
    DeterministicCheck,
    _is_any_address,
    describe_policy,
    service_value_anchors,
)
from frr.application.flow_assessment import (
    WIDE_RANGE_REPORT,
    category_match,
    notable_services_in,
    wide_port_spans,
)
from frr.application.flow_catalog import CLEAR_TEXT, DATABASE, REMOTE_DESKTOP, ServiceCategory
from frr.application.flow_semantics import address_shape, is_negated
from frr.application.rule_advice import rule_advice
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


class BroadSourceAllowCheck(DeterministicCheck):
    id = "FRR-POLICY-006"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        return self._broad_policy_findings(model, "sources", "source")

    def _broad_policy_findings(self, model: CommonFirewallModel, field: str, label: str) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            values = getattr(policy, field)
            if policy.disabled or policy.action != "allow" or not self._has_any(values):
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[Evidence(location=policy.id, detail=f"Unrestricted {label}. {describe_policy(policy)}")],
                    title_values={"policy_name": policy.name},
                    target_values={**self.policy_target(policy), "rule_advice": rule_advice(self.id, policy)},
                )
            )
        return findings

    def _has_any(self, values: list[str]) -> bool:
        lowered = {value.lower() for value in values}
        # "Everything except X" is as broad as the check is asking about.
        return not lowered or bool({"any", "all", "0.0.0.0/0"}.intersection(lowered)) or any(
            is_negated(value) for value in values
        )


class BroadDestinationAllowCheck(BroadSourceAllowCheck):
    id = "FRR-POLICY-007"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        return self._broad_policy_findings(model, "destinations", "destination")


class BroadServiceAllowCheck(BroadSourceAllowCheck):
    id = "FRR-POLICY-008"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        return self._broad_policy_findings(model, "services", "service")


class WidePortRangeCheck(DeterministicCheck):
    """An allow rule opening a port range rather than services.

    The service-category controls used to read a range as the services inside
    it, so `TCP-1024-65535` was reported as exposing db2, elasticsearch,
    memcached, mongodb, ms-sql, mysql, oracle, RDP and VNC at once, and
    Windows RPC's 49152-65535 as "db2 (tcp/50000)" on every domain-controller
    rule. The range is the condition, so it is reported as one; the notable
    services inside it are listed as what it includes, not as what the rule
    was written for.
    """

    id = "FRR-POLICY-023"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            spans = wide_port_spans(policy)
            if not spans:
                continue
            total = sum(high - low + 1 for _, _, low, high in spans)
            notable = notable_services_in(spans)
            if total <= WIDE_RANGE_REPORT and not notable:
                continue
            shown = ", ".join(f"{proto}/{low}-{high}" for _, proto, low, high in spans[:4])
            included = f" It includes {', '.join(notable[:6])}{' and more' if len(notable) > 6 else ''}." if notable else ""
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"Opens {shown} ({total:,} ports).{included} "
                            f"{describe_policy(policy, first_services=[raw for raw, *_ in spans])}",
                            config_anchor=["set service", "service ", *service_value_anchors(policy.services)],
                            matched_values=list(dict.fromkeys(raw for raw, *_ in spans)),
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values={**self.policy_target(policy), "rule_advice": rule_advice(self.id, policy)},
                )
            )
        return findings


class AnyProtocolAllowCheck(DeterministicCheck):
    """Nipper `FILTERRULE-ALLPROTO`. A service unrestricted at the IP layer.

    ``FRR-POLICY-008`` reports a service of `any`, which is the port dimension.
    A rule can name a service and still carry every IP protocol -- FortiOS
    `set protocol IP`, an ASA `permit ip`, a `protocol 0` object -- so GRE and
    ESP pass through a rule written for a TCP application.
    """

    id = "FRR-POLICY-015"

    #: Service values that name the IP layer itself and restrict nothing below
    #: it.  ``ip/47`` is GRE and ``ip/135`` is Mobility Header: an IP-protocol
    #: service that names its protocol number permits only that protocol, so
    #: the match has to be exact rather than a prefix.
    _ANY_PROTOCOL = {"ip", "ipv4", "ipv6", "ip/0", "ip/any", "ip/all"}

    #: A service *object* can carry the same meaning under a name that says
    #: nothing about it.  One real FortiGate defines both ``TRACEROUTE``
    #: (udp/33434-33535) and ``Traceroute`` (``set protocol IP``, no protocol
    #: number, so every IP protocol); 84 allow rules name the second and the
    #: check saw only the name.  Names are resolved through service groups too.
    _GROUP_DEPTH = 4

    def _ip_layer_objects(self, model: CommonFirewallModel) -> set[str]:
        direct = {
            service.name.lower()
            for service in model.service_objects
            if (service.protocol or "").lower() in {"ip", "ipv4", "ipv6"} and not service.port
        }
        if not direct:
            return direct
        groups = {
            group.name.lower(): [member.lower().strip('"') for member in group.members]
            for group in model.object_groups
            if group.kind in {None, "service"}
        }
        resolved = set(direct)
        for _ in range(self._GROUP_DEPTH):
            grew = False
            for name, members in groups.items():
                if name not in resolved and any(member in resolved for member in members):
                    resolved.add(name)
                    grew = True
            if not grew:
                break
        # ``any``/``all`` is the unrestricted service itself, which
        # ``FRR-POLICY-008`` already reports as a broad service; reporting it
        # twice would say the same thing about the same rule under two titles.
        return resolved - {"any", "all"}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        resolver = self._ip_layer_objects(model)
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            matched = [
                value
                for value in policy.services
                if self._is_any_protocol(value) or value.lower().strip('"') in resolver
            ]
            if not matched:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"Service permits every IP protocol: {', '.join(sorted(set(matched)))}",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings

    def _is_any_protocol(self, value: str) -> bool:
        return value.strip().lower() in self._ANY_PROTOCOL


class AnyIpAllowCheck(DeterministicCheck):
    """Nipper `FILTERRULE-ANYIP`. Unrestricted on both address dimensions.

    ``FRR-POLICY-001`` covers the rule that is also unrestricted on service.
    A rule that names a service but neither endpoint is a different condition:
    the service is the only control on it.
    """

    id = "FRR-POLICY-016"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            if not (_is_any_address(policy.sources) and _is_any_address(policy.destinations)):
                continue
            if _is_any_address(policy.services):
                continue  # FRR-POLICY-001 already reports the any/any/any rule
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail="Source and destination are both unrestricted; only "
                            f"the service limits this rule: {', '.join(policy.services) or 'not extracted'}",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings


class BroadSourceNetworkCheck(DeterministicCheck):
    """Nipper `FILTERRULE-SUBSRC`/`FILTERRULE-RNGSRC`.

    ``FRR-POLICY-006`` fires only on a literal `any`, so a rule admitting a
    whole /16 passed silently. A /24 is an ordinary segment and reporting every
    one of them would bury the rule that opens a /12, so only a block wider
    than a single /24 counts.
    """

    id = "FRR-POLICY-017"
    field = "sources"
    label = "Source"

    #: Widest block treated as ordinary segment granularity.
    IPV4_PREFIX_LIMIT = 24
    IPV6_PREFIX_LIMIT = 64

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            values = getattr(policy, self.field)
            if _is_any_address(values):
                continue  # reported as a broad source/destination instead
            widest = self._widest_network(values)
            if widest is None:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"{self.label} {widest.label} covers {widest.size} addresses",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings

    def _widest_network(self, values: list[str]):
        """Widest block among the values, read through the shared shape helper.

        Parsing the value as CIDR directly missed every FortiOS network, which
        is written ``10.1.0.0 255.255.0.0``, and every Cisco wildcard form.  On
        a 1,434-rule FortiGate that left this control silent while Nipper
        counted hundreds of subnet-sourced rules.
        """
        widest = None
        for value in values:
            shape = address_shape(value)
            if shape.kind != "subnet" or shape.prefixlen is None:
                continue
            limit = self.IPV6_PREFIX_LIMIT if ":" in shape.label else self.IPV4_PREFIX_LIMIT
            if shape.prefixlen >= limit:
                continue
            if widest is None or shape.size > widest.size:
                widest = shape
        return widest


class BroadDestinationNetworkCheck(BroadSourceNetworkCheck):
    """Nipper `FILTERRULE-SUBDST`/`FILTERRULE-RNGDST`."""

    id = "FRR-POLICY-018"
    field = "destinations"
    label = "Destination"


class _ServiceCategoryPolicyCheck(DeterministicCheck):
    """Report allow rules that expose one class of service.

    These three controls used to match on words in the service string: the
    markers included ``"21"`` and ``"23"``, so a FortiGate object listing
    ``4 21-25 53 79 88 110-111 143`` matched, and the evidence then echoed that
    whole string back. It was right for the wrong reason and told the reader
    nothing about *which* service was exposed.

    They now use the same port analysis as the network-flow test cases, so a
    port range is resolved to what it actually opens and the evidence names it:
    ``ftp (tcp/21), telnet (tcp/23), smtp (tcp/25)``.
    """

    category: ServiceCategory

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            match = category_match(policy, self.category)
            # An "implied" match is a rule whose service is unrestricted. That
            # is already reported as an any-service rule, and repeating it here
            # once per category turned one condition into four findings.
            if match is None or match.basis != "explicit":
                continue
            # Which of the rule's resolved values raised it, so the proof can
            # follow that value through its objects to the line opening it.
            matched = [
                value for value in policy.services
                if (one := category_match(SimpleNamespace(services=[value]), self.category))
                and one.basis == "explicit"
            ]
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"{match.detail}. {describe_policy(policy, first_services=matched)}",
                            matched_values=matched,
                            # The rule's service setting is what raises this,
                            # so it is the proof -- not the line that names the
                            # rule.  The checks run on the expanded model,
                            # where a service reads as the ports it resolved
                            # to, so the setting is anchored by its keyword and
                            # the resolved values are offered after it for the
                            # platforms that write the value inline -- the
                            # value that raised the finding first, so a rule
                            # carrying HTTPS and SMTP is proved by its SMTP
                            # line.  The loose ``service `` comes last: tried
                            # earlier, it proved a Sophos rule by its
                            # Description, "Access to TPB Email service from
                            # the Internet", not its ``<Service>SMTP</Service>``.
                            config_anchor=list(dict.fromkeys([
                                "set service",
                                *service_value_anchors(matched),
                                *service_value_anchors(policy.services),
                                "service ",
                            ])),
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values={
                        **self.policy_target(policy),
                        "rule_advice": rule_advice(self.id, policy, match.items),
                    },
                )
            )
        return findings


class CleartextServicePolicyCheck(_ServiceCategoryPolicyCheck):
    id = "FRR-POLICY-009"
    category = CLEAR_TEXT


class RdpPolicyReviewCheck(_ServiceCategoryPolicyCheck):
    id = "FRR-POLICY-010"
    category = REMOTE_DESKTOP


class DatabaseServicePolicyReviewCheck(_ServiceCategoryPolicyCheck):
    id = "FRR-POLICY-011"
    category = DATABASE


class AdministrativeAccessPolicyCheck(DeterministicCheck):
    """Nipper `NSA-FLTR-007`, "Rules Allow Access To Administrative Services".

    The device's own control plane put inside the data path.  FRR reported
    administrative exposure only from a zone that declares admin services
    (`FRR-MGMT-006`/`007`), which is an SFOS-shaped idea; every other platform
    expresses it as an ordinary rule whose destination is the appliance.  On
    one real SonicWall the rules read
    ``Partner_Public_IP -> All X2 Management IP : HTTPS Management`` and FRR
    said nothing about them.

    Two shapes are recognised, and only these two, so an ordinary rule to a
    server on tcp/443 is not swept up:

    * the service is one the platform names for managing itself -- SonicOS
      writes "HTTPS Management", "SSH Management" -- which exists for no other
      purpose; or
    * the destination is the appliance's own address (an interface address, or
      an object whose name says so) and the service is an administrative
      protocol.
    """

    id = "FRR-POLICY-022"

    #: Ports that administer a network device.
    _ADMIN_PORTS = {22, 23, 80, 443, 161, 162, 8443}
    #: Destination object names that name the appliance itself.
    _DEVICE_NAME = re.compile(
        r"\b(management|mgmt)\s+ip\b|\binterface\s+ip\b|\bself\b|\bthis[- ]device\b",
        re.IGNORECASE,
    )
    _ADMIN_SERVICE_NAME = re.compile(r"\bmanagement\b|\badmin(istration)?\b", re.IGNORECASE)

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        device_addresses = self._device_addresses(model)
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            named = [value for value in policy.services if self._ADMIN_SERVICE_NAME.search(value)]
            reason = None
            if named:
                reason = f"service {', '.join(sorted(set(named))[:4])} administers the appliance itself"
            elif self._targets_device(policy, device_addresses) and self._administrative(policy):
                reason = (
                    f"destination {', '.join(policy.destinations[:3])} is the appliance's own "
                    f"management address and the rule carries {', '.join(policy.services[:3])}"
                )
            if reason is None:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"{describe_policy(policy)}. Administrative access: {reason}.",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings

    def _device_addresses(self, model: CommonFirewallModel) -> set[str]:
        """The appliance's own host addresses -- never their subnets.

        Including ``network_prefixes`` made the interface's whole segment count
        as "the device", so a rule to the 203.0.113.0/24 LAN read as a rule to
        the firewall.  Only the host address on the interface is the device.
        """
        values: set[str] = set()
        for interface in model.interfaces:
            if interface.ip_address:
                values.add(interface.ip_address.split("/")[0].split()[0])
        return values

    def _targets_device(self, policy, device_addresses: set[str]) -> bool:
        for value in policy.destinations:
            if self._DEVICE_NAME.search(value):
                return True
            if not self._is_single_host(value):
                continue
            if value.split("/")[0].split()[0] in device_addresses:
                return True
        return False

    @staticmethod
    def _is_single_host(value: str) -> bool:
        """A destination that names one address, not a range or a network."""
        text = value.strip()
        if "-" in text:
            return False
        if "/" in text:
            return text.rsplit("/", 1)[-1] in {"32", "128"}
        parts = text.split()
        if len(parts) == 2:
            return parts[1] in {"255.255.255.255", "/32"}
        return len(parts) == 1

    def _administrative(self, policy) -> bool:
        for value in policy.services:
            for port in re.findall(r"\b(\d{1,5})\b", value):
                if int(port) in self._ADMIN_PORTS:
                    return True
        return False
