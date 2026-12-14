"""Parser for Junos on EX/QFX switches and MX/ACX/PTX routers (2026-12-10).

Junos is one operating system across Juniper's firewalls, switches and
routers, so the system-level readers (accounts, SNMP, NTP, syslog, services,
static routes) are the SRX parser's and are inherited.  What differs is the
data plane: an EX switch has switch ports and VLANs, a router has routed
units, and both filter traffic with stateless ``firewall filter`` terms
instead of zone-based security policies.  An export with any SRX security
stanza (``security policies|zones|nat``) is never claimed here.
"""

from __future__ import annotations

import ipaddress
import re

from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
    HighAvailability,
    Interface,
    Layer2Settings,
    LocalUser,
    OspfSettings,
    PasswordPolicy,
    SecurityPolicy,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.juniper_junos.device import (
    JunosDevice,
    build_device,
    is_management,
    port_key,
)
from frr.infrastructure.parsers.juniper_junos.statements import junos_platform_evidence
from frr.infrastructure.parsers.juniper_srx.parser import JuniperSrxParser

#: Junos port names a filter term may use, to the numbers the checks read.
PORT_NAMES = {
    "ftp": "21", "ftp-data": "20", "ssh": "22", "telnet": "23", "smtp": "25", "domain": "53", "tftp": "69",
    "http": "80", "kerberos-sec": "88", "pop3": "110", "sunrpc": "111", "ntp": "123", "netbios-ns": "137",
    "netbios-dgm": "138", "netbios-ssn": "139", "imap": "143", "snmp": "161", "snmptrap": "162", "bgp": "179",
    "ldap": "389", "https": "443", "microsoft-ds": "445", "syslog": "514", "ldaps": "636", "netconf": "830",
    "radius": "1812", "radacct": "1813", "tacacs": "49", "tacacs-ds": "65", "xnm-clear-text": "3221",
    "xnm-ssl": "3220", "bootps": "67", "bootpc": "68", "login": "513", "shell": "514", "exec": "512",
    "finger": "79", "ms-sql-s": "1433", "mysql": "3306", "rdp": "3389", "ms-wbt-server": "3389",
}


class JuniperJunosParser(JuniperSrxParser):
    plugin_name = "juniper_junos"
    capabilities = {"security_policies": True, "interfaces": True, "management": True, "switching": True}

    def __init__(self) -> None:
        super().__init__()
        self.vendor = FirewallVendor.JUNIPER_JUNOS

    # ------------------------------------------------------------------ detection
    def can_parse(self, config_text: str) -> bool:
        return junos_platform_evidence(config_text) is not None

    def match_strength(self, config_text: str) -> int:
        """Clearly above the SRX parser (at most ~19 shared markers) when claimed."""
        evidence = junos_platform_evidence(config_text)
        if evidence is None:
            return 0
        switch, router = evidence
        return 50 + switch + router

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        device = build_device(config_text)
        return sum(
            1 for key, terms in device.filters.items() for term in terms
            if not is_routing_engine_filter(device.filter_bindings.get(key, []))
            and not (any(a.startswith("next term") for a in term.then)
                    and not any(a.startswith(("accept", "discard", "reject")) for a in term.then))
        ) or None

    # ------------------------------------------------------------------ parse
    def parse(self, config_text: str) -> CommonFirewallModel:
        source_hash = config_hash(config_text)
        device = build_device(config_text)
        # The inherited readers take the statements as text, with groups and
        # interface ranges already applied.
        flat = "\n".join(statement.text() for statement in device.statements)
        model = super().parse(flat)
        model.vendor = self.vendor
        model.raw_config_hash = source_hash
        lines = [statement.text() for statement in device.statements]

        model.device_name = self._hostname(flat) or model.device_name
        model.context_name = model.device_name
        model.system_settings.hostname = model.device_name
        model.os_name = "Junos"
        model.os_version = self._version(flat)
        model.device_type = "Juniper Junos Switch (EX/QFX)" if device.switching else "Juniper Junos Router (MX/ACX/PTX)"

        # SRX-only constructs never exist on these platforms.
        model.zones, model.zone_details, model.nat_policies = [], [], []
        model.vpn_configuration, model.schedules = [], []
        model.address_objects = []

        model.interfaces = self._interfaces(device)
        model.layer2 = self._layer2(device, model.interfaces)
        model.security_policies = self._filter_policies(device)
        model.routes = self._resolve_route_interfaces(model)
        model.management_services = [s for s in model.management_services if s != "finger"]
        self._interface_management_services(device, model.interfaces)
        model.local_users = self._accounts(device, model.local_users)
        model.ospf = self._ospf(device)
        model.ntp = self._ntp(device, model.ntp)
        model.high_availability = self._high_availability(device)
        self._system(device, model, lines)
        return model

    # ------------------------------------------------------------------ interfaces
    def _interfaces(self, device: JunosDevice) -> list[Interface]:
        interfaces: list[Interface] = []
        ports = {(port.physical.name, port.unit.unit): port for port in device.ports}
        vrf_of: dict[str, str] = {}
        for s in device.find("routing-instances", None, "interface"):
            if len(s.tokens) > 3:
                vrf_of[s.tokens[3]] = s.tokens[1]
        edge, bpdu, root, mac_limited = self._port_guards(device)
        for physical in device.physicals.values():
            if physical.name.lower() == "interface-range":
                continue
            if physical.lag_parent and not physical.units:
                # An aggregate member is configured through its bundle: on a
                # layer-2 bundle it is a switch port in the bundle's mode; a
                # routed bundle's member has no role of its own and is left out.
                bundle = next((p for p in device.ports if p.physical.name == physical.lag_parent), None)
                if bundle is not None:
                    interfaces.append(Interface(
                        name=physical.name, enabled=not physical.disabled, interface_type="switchport",
                        switchport_mode=bundle.mode, negotiation_disabled=True,
                        parent_interface=physical.lag_parent,
                    ))
                continue
            if not physical.units:
                # A port with no logical unit carries no traffic.
                interfaces.append(Interface(
                    name=physical.name, enabled=not physical.disabled,
                    parent_interface=physical.lag_parent,
                    interface_type="lag-member" if physical.lag_parent else "physical",
                    configured=bool(physical.lag_parent or physical.substantive),
                ))
                continue
            for unit in physical.units.values():
                port = ports.get((physical.name, unit.unit))
                enabled = not (unit.disabled or physical.disabled)
                if port is not None:
                    key = port.name
                    guard = key in bpdu or (device_bpdu_default(device) and key in edge)
                    interfaces.append(Interface(
                        name=port.name, enabled=enabled, interface_type="switchport",
                        switchport_mode=port.mode, vlan_id=port.access_vlan,
                        negotiation_disabled=True,  # Junos has no DTP
                        portfast_enabled=key in edge, bpdu_guard_enabled=guard,
                        root_guard_enabled=key in root, port_security_enabled=key in mac_limited,
                        parent_interface=physical.lag_parent,
                    ))
                    continue
                address = unit.addresses[0][0] if unit.addresses else (
                    unit.addresses6[0][0] if unit.addresses6 else unit.other_inet
                )
                networks = [n for n in (_network(a) for a, _ in unit.addresses + unit.addresses6) if n]
                kind = (
                    "loopback" if physical.name.startswith("lo") else
                    "management" if is_management(physical.name) else
                    "vlan" if physical.name in {"irb", "vlan"} else "logical"
                )
                configured = bool(unit.families or unit.addresses or unit.description or unit.vlan_tag)
                interfaces.append(Interface(
                    name=unit.name, enabled=enabled, ip_address=address, network_prefixes=networks,
                    interface_type=kind, vrf=vrf_of.get(unit.name),
                    parent_interface=physical.lag_parent, configured=configured,
                ))
        return interfaces

    @staticmethod
    def _port_guards(device: JunosDevice) -> tuple[set[str], set[str], set[str], set[str]]:
        edge: set[str] = set()
        bpdu: set[str] = set()
        root: set[str] = set()
        limited: set[str] = set()
        all_ports = {port.name for port in device.ports}

        def names(token: str) -> set[str]:
            return all_ports if token.lower() == "all" else set(device.port_refs(token))

        for s in device.statements:
            low = s.low
            if low[0] == "protocols" and len(low) > 2 and low[1] in {"rstp", "mstp", "vstp", "stp"} and "interface" in low:
                i = low.index("interface")
                if i + 1 >= len(low):
                    continue
                target = names(s.tokens[i + 1])
                rest = low[i + 2:]
                if "edge" in rest:
                    edge |= target
                if "no-root-port" in rest:
                    root |= target
            elif (s.starts("protocols", "layer2-control", "bpdu-block", "interface")
                  or s.starts("ethernet-switching-options", "bpdu-block", "interface")) and len(low) > 4:
                if "disable" not in low[5:]:
                    bpdu |= names(s.tokens[4] if low[0] == "protocols" else s.tokens[3])
            elif "mac-limit" in low or "interface-mac-limit" in low:
                if "interface" in low:
                    i = low.index("interface")
                    if i + 1 < len(low):
                        limited |= names(s.tokens[i + 1])
            elif s.starts("protocols", "dot1x", "authenticator", "interface") and len(low) > 4:
                if "disable" not in low[5:]:
                    limited |= names(s.tokens[4])
            elif s.starts("interfaces") and "ethernet-switching" in low and (
                "mac-limit" in low or "interface-mac-limit" in low
            ):
                limited.add(port_key(s.tokens[1]))
        # A non-ELS ``bpdu-block interface`` names the physical port only.
        return edge, bpdu, root, limited

    @staticmethod
    def _layer2(device: JunosDevice, interfaces: list[Interface]) -> Layer2Settings:
        settings = Layer2Settings(spanning_tree_capable=device.switching)
        settings.bpdu_guard_default = device_bpdu_default(device)
        # Junos has no device-wide loop guard; loop protection is per port
        # (``bpdu-timeout-action block``).  A port that runs it is the setting.
        settings.loop_guard_default = any(
            "bpdu-timeout-action" in s.low and "block" in s.low for s in device.find("protocols")
        )
        return settings

    @staticmethod
    def _interface_management_services(device: JunosDevice, interfaces: list[Interface]) -> None:
        by_name = {interface.name: interface for interface in interfaces}
        for s in device.find("system", "services", "web-management"):
            low = s.low
            if len(low) > 5 and low[3] in {"http", "https"} and low[4] == "interface":
                interface = by_name.get(s.tokens[5])
                if interface is not None and low[3] not in interface.management_services:
                    interface.management_services.append(low[3])

    # ------------------------------------------------------------------ filters
    def _filter_policies(self, device: JunosDevice) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        for (family, name), terms in device.filters.items():
            bound = device.filter_bindings.get((family, name), [])
            if not bound and family == "inet":
                # ``firewall filter X`` without a family is inet; the binding
                # may still say ``family inet filter input X``.
                bound = device.filter_bindings.get(("inet", name), [])
            if is_routing_engine_filter(bound):
                continue
            rulebase = name if family == "inet" else f"{name} ({family})"
            for sequence, term in enumerate(terms, start=1):
                then = term.then
                if any(action.startswith(("discard", "reject")) for action in then):
                    action = "deny"
                elif any(action.startswith("accept") for action in then):
                    action = "allow"
                elif any(action.startswith("next term") for action in then):
                    # Not a decision: evaluation continues with the next term.
                    continue
                else:
                    # No terminating action: Junos accepts the packet.
                    action = "allow"
                sources = self._addresses(device, term, ("source-address", "ip-source-address", "address",
                                                          "source-prefix-list", "prefix-list"))
                destinations = self._addresses(device, term, ("destination-address", "ip-destination-address",
                                                               "address", "destination-prefix-list", "prefix-list"))
                policies.append(SecurityPolicy(
                    id=f"{rulebase}:{term.term}",
                    name=term.term,
                    sources=sources or ["any"],
                    destinations=destinations or ["any"],
                    services=self._services(term),
                    source_ports=[PORT_NAMES.get(p.lower(), p) for p in term.from_.get("source-port", [])],
                    action=action,
                    logging_enabled=any(a.startswith(("log", "syslog")) for a in then),
                    raw=f"firewall family {family} filter {name} term {term.term}",
                    rulebase_name=rulebase,
                    sequence=sequence,
                    attached_interface=bound[0][0] if bound else None,
                    direction={"input": "in", "output": "out"}.get(bound[0][1]) if bound else None,
                    enforced=bool(bound),
                ))
        return policies

    @staticmethod
    def _addresses(device: JunosDevice, term, keys: tuple[str, ...]) -> list[str]:
        values: list[str] = []
        for key in keys:
            for value in term.from_.get(key, []):
                if key.endswith("prefix-list"):
                    values.extend(device.prefix_lists.get(value) or [f"prefix-list {value}"])
                else:
                    values.append(value)
        return list(dict.fromkeys(values))

    @staticmethod
    def _services(term) -> list[str]:
        protocols = [p.lower() for p in term.from_.get("protocol", []) + term.from_.get("ip-protocol", [])
                     + term.from_.get("next-header", [])]
        ports = [PORT_NAMES.get(p.lower(), p) for p in term.from_.get("destination-port", []) + term.from_.get("port", [])]
        if ports:
            carriers = [p for p in protocols if p in {"tcp", "udp", "sctp"}] or ["tcp", "udp"]
            return [f"{proto}/{port}" for proto in carriers for port in ports]
        if protocols:
            return protocols
        if term.from_.get("icmp-type"):
            return ["icmp"]
        return ["any"]

    # ------------------------------------------------------------------ routing
    @staticmethod
    def _resolve_route_interfaces(model: CommonFirewallModel):
        """A next hop on a connected subnet leaves through that interface."""
        subnets = []
        for interface in model.interfaces:
            for prefix in interface.network_prefixes:
                try:
                    subnets.append((ipaddress.ip_network(prefix), interface.name))
                except ValueError:
                    continue
        for route in model.routes:
            if route.interface or not route.gateway:
                continue
            gateway = route.gateway
            if re.match(r"^(?:ge|xe|et|ae|irb|lo|gr|ip|st|fe|mge)-?\d*\S*\.\d+$", gateway):
                route.interface, route.gateway = gateway, None
                continue
            try:
                hop = ipaddress.ip_address(gateway)
            except ValueError:
                continue
            match = next((name for network, name in subnets if hop in network), None)
            if match:
                route.interface = match
        return model.routes

    @staticmethod
    def _ospf(device: JunosDevice) -> OspfSettings:
        instances: list[str] = []
        limit = None
        for s in device.statements:
            low = s.low
            instance = None
            if low[0] == "routing-instances" and len(low) > 3:
                instance, low = s.tokens[1], low[2:]
            if len(low) > 2 and low[0] == "protocols" and low[1] in {"ospf", "ospf3"}:
                label = low[1].upper().replace("OSPF3", "OSPFv3") + (f" ({instance})" if instance else "")
                if label not in instances:
                    instances.append(label)
                if low[2] == "database-protection" and "maximum-lsa" in low:
                    value = low[low.index("maximum-lsa") + 1] if low.index("maximum-lsa") + 1 < len(low) else ""
                    if value.isdigit():
                        limit = int(value)
        return OspfSettings(enabled=bool(instances), instances=instances, lsa_limit=limit, lsa_limit_declared=limit)

    # ------------------------------------------------------------------ system
    @staticmethod
    def _ntp(device: JunosDevice, existing):
        servers: list[str] = []
        keyed: list[str] = []
        keys = trusted = False
        for s in device.find("system", "ntp"):
            low = s.low
            if len(low) > 3 and low[2] in {"server", "peer"}:
                servers.append(s.tokens[3])
                if "key" in low[4:]:
                    keyed.append(s.tokens[3])
            elif len(low) > 2 and low[2] == "authentication-key":
                keys = True
            elif len(low) > 2 and low[2] == "trusted-key":
                trusted = True
        servers = list(dict.fromkeys(servers))
        return existing.model_copy(update={
            "enabled": bool(servers), "servers": servers,
            "authentication_enabled": keys and trusted,
            "authenticated_servers": sorted(set(keyed)) if keys and trusted else [],
            "server_authentication_exported": True,
        })

    def _accounts(self, device: JunosDevice, users: list[LocalUser]) -> list[LocalUser]:
        # The template account for remote (RADIUS/TACACS+) users authenticates
        # nothing locally.
        for user in users:
            if user.name == "remote":
                user.authentication = "remote"
        return users

    @staticmethod
    def _high_availability(device: JunosDevice) -> HighAvailability:
        members = {s.tokens[2] for s in device.find("virtual-chassis", "member") if len(s.tokens) > 2}
        if len(members) >= 2:
            return HighAvailability(enabled=True, mode="virtual-chassis")
        if device.has("chassis", "redundancy") or device.has("chassis", "redundancy-group"):
            return HighAvailability(enabled=True, mode="dual routing engine")
        if any(unit.vrrp for unit in device.units()):
            return HighAvailability(enabled=True, mode="VRRP")
        return HighAvailability()

    def _system(self, device: JunosDevice, model: CommonFirewallModel, lines: list[str]) -> None:
        settings = model.system_settings
        settings.pre_login_banner = settings.post_login_banner = None
        message = device.first("system", "login", "message")
        if message is not None:
            settings.pre_login_banner = " ".join(message.tokens[3:]) or None
            settings.pre_login_banner_enabled = True if settings.pre_login_banner else None
        announcement = device.first("system", "login", "announcement")
        if announcement is not None:
            settings.post_login_banner = " ".join(announcement.tokens[3:]) or None
            settings.post_login_banner_enabled = True if settings.post_login_banner else None

        # Idle timeout is set per login class.  The predefined classes
        # (super-user, operator, read-only) carry none, so an account in one of
        # them is never logged out.
        class_timeout: dict[str, int] = {}
        for s in device.find("system", "login", "class"):
            low = s.low
            if len(low) > 5 and low[4] == "idle-timeout" and low[5].isdigit():
                class_timeout[s.tokens[3]] = int(low[5])
        in_use: dict[str, list[str]] = {}
        for s in device.find("system", "login", "user"):
            if len(s.low) > 5 and s.low[4] == "class":
                in_use.setdefault(s.tokens[5], []).append(s.tokens[3])
        timeouts = [class_timeout[c] for c in in_use if c in class_timeout and class_timeout[c] > 0]
        settings.admin_timeout_minutes = max(timeouts) if timeouts else None
        settings.admin_lines_without_timeout = [
            f"login class {name} (users: {', '.join(users)})"
            for name, users in in_use.items() if class_timeout.get(name, 0) <= 0
        ]

        policy = PasswordPolicy()
        fields = {
            "minimum-length": "minimum_length", "minimum-upper-cases": "minimum_uppercase",
            "minimum-lower-cases": "minimum_lowercase", "minimum-numerics": "minimum_numbers",
            "minimum-punctuations": "minimum_special", "minimum-reuse": "history_count",
        }
        text: list[str] = []
        for s in device.find("system", "login", "password"):
            low = s.low
            if len(low) > 4 and low[3] in fields and low[4].isdigit():
                setattr(policy, fields[low[3]], int(low[4]))
                policy.exported = True
            if len(low) > 4 and low[3] == "maximum-lifetime" and low[4].isdigit():
                settings.password_expiry_days = int(low[4])
            text.append(s.text())
        tries = device.first("system", "login", "retry-options", "tries-before-disconnect")
        if tries is not None and device.has("system", "login", "retry-options", "lockout-period"):
            value = tries.low[4] if len(tries.low) > 4 else ""
            if value.isdigit():
                policy.lockout_threshold = int(value)
                policy.exported = True
        settings.password_policy_settings = policy
        settings.password_policy = "; ".join(text) or None


def is_routing_engine_filter(bindings: list[tuple[str, str, int | None]]) -> bool:
    """A filter applied only on lo0 protects the Routing Engine (management
    plane), like a Cisco ``access-class``: it is read into management access
    and FRR-MGMT-013, not into the transit rulebase.  Its terms have the
    device itself as their destination, so reading them as transit rules
    reported every "accept OSPF" term as any-to-any."""
    return bool(bindings) and all(where.startswith("lo0.") for where, _, _ in bindings)


def device_bpdu_default(device: JunosDevice) -> bool:
    """``bpdu-block-on-edge`` shuts any edge port that receives a BPDU."""
    return any(
        len(s.low) > 2 and s.low[1] in {"rstp", "mstp", "vstp"} and "bpdu-block-on-edge" in s.low
        for s in device.find("protocols")
    )


def _network(address: str) -> str | None:
    try:
        return str(ipaddress.ip_interface(address).network)
    except ValueError:
        return None
