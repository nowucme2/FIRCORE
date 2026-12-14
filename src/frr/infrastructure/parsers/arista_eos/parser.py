"""Parser for Arista EOS configurations (switches and routers), 2026-12-10.

EOS writes IOS-like CLI, so the access-list entry grammar, static-route form
and OSPF process reading are inherited from the Cisco IOS parser.  Everything
else is read here, from the EOS form of the statement, because the IOS reader
gets EOS wrong in ways that put false findings in a report:

* an ``Ethernet`` port is a switch port by default, with no ``switchport``
  line at all, so the IOS reader saw a 48-port access switch as a router;
* management services live in ``management ssh`` / ``management telnet`` /
  ``management api http-commands`` blocks whose ``shutdown`` / ``no
  shutdown`` and VRF sub-blocks decide what is on; SSH is on by default and
  Telnet and eAPI are off, none of which appears in the export;
* the ACL that restricts SSH is bound inside ``management ssh`` and would
  otherwise be assessed as a traffic filter;
* ``ntp server vrf MGMT 10.0.0.1`` and ``logging vrf MGMT host ...`` put the
  VRF name where the IOS reader expects the address;
* there is no DTP, no ``line vty`` and no ``exec-timeout``: idle timeouts are
  ``idle-timeout`` under each management block and default to never.
"""

from __future__ import annotations

import ipaddress
import re

from frr.domain.common_model import (
    AaaSettings,
    CommonFirewallModel,
    FirewallVendor,
    HighAvailability,
    Interface,
    LocalUser,
    LoggingSettings,
    ManagementAccess,
    NtpSettings,
    ParsedFirewallInventory,
    SecurityPolicy,
    SnmpSettings,
    SystemSettings,
)
from frr.infrastructure.parsers.arista_eos.eos_cli import (
    EosAcl,
    acl_sources,
    acl_uses,
    api_protocols,
    banners,
    direct_body,
    eos_blocks,
    management_only,
    management_states,
    read_acls,
    read_eos_ports,
    switching_device,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.cisco_ios.parser import CiscoIosParser

OS_NAME = "Arista EOS"

#: Constructs that occur in EOS exports and in no other vendor's.
_MARKERS = (
    re.compile(r"^!\s*device:\s*\S+\s*\(.*\bEOS-\d", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^!?\s*boot system flash:/?EOS", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^daemon TerminAttr\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^management api http-commands\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^transceiver qsfp default-mode\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^service routing protocols model\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^management (?:ssh|console|telnet|security)\s*$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^username \S+ .*\bsecret sha512 \$6\$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^spanning-tree edge-port bpdu(?:guard|filter) default\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^vrf instance \S+", re.IGNORECASE | re.MULTILINE),
)

_SEVERITY_NAMES = {
    "emergencies": 0,
    "alerts": 1,
    "critical": 2,
    "errors": 3,
    "warnings": 4,
    "notifications": 5,
    "informational": 6,
    "debugging": 7,
}


class AristaEosParser(CiscoIosParser):
    vendor = FirewallVendor.ARISTA_EOS
    plugin_name = "arista_eos"
    capabilities = {
        "security_policies": True,
        "interfaces": True,
        "management": True,
        "switching": True,
    }

    def __init__(self) -> None:
        super().__init__()
        self.vendor = FirewallVendor.ARISTA_EOS
        self.indicators = ()

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------

    @staticmethod
    def markers(config_text: str) -> int:
        return sum(1 for marker in _MARKERS if marker.search(config_text))

    def can_parse(self, config_text: str) -> bool:
        return self.markers(config_text) > 0

    def match_strength(self, config_text: str) -> int:
        """Above every IOS/Junos claim when an EOS-only construct is present.

        ``vrf instance`` alone is weak evidence; one more marker, or the
        ``! device: ... EOS-`` header, settles it.
        """
        found = self.markers(config_text)
        if not found:
            return 0
        if found == 1 and re.search(r"^vrf instance \S+", config_text, re.IGNORECASE | re.MULTILINE):
            return 0
        return 50 + found

    # ------------------------------------------------------------------
    # Access lists
    # ------------------------------------------------------------------

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        lines, blocks = eos_blocks(config_text)
        ports = read_eos_ports(blocks)
        uses = acl_uses(blocks, ports)
        count = sum(
            len(acl.entries)
            for acl in read_acls(blocks)
            if acl.family != "mac" and not management_only(acl, uses)
        )
        return count or None

    def _policies(self, acls: list[EosAcl], uses) -> list[SecurityPolicy]:
        """Every IP access-list entry, bound to the interface that applies it.

        A list applied only to the management plane (``management ssh``,
        SNMP, the control plane) is not a traffic filter and is left out; a
        list no interface applies -- one a route-map matches, say -- is kept
        with ``enforced=False``.
        """
        policies: list[SecurityPolicy] = []
        for acl in acls:
            if acl.family == "mac" or management_only(acl, uses):
                continue
            bindings = uses.interface.get(acl.name.lower(), [])
            for position, (number, sequence, text) in enumerate(acl.entries, start=1):
                body = re.sub(r"^\d+\s+", "", text)
                tokens = body.split()
                action = tokens[0].lower()
                if acl.standard:
                    source = acl_sources(EosAcl(acl.name, acl.number, True, acl.family, [(number, sequence, f"permit {' '.join(tokens[1:])}")]))
                    policy = SecurityPolicy(
                        id="",
                        name="",
                        sources=source or ["any"],
                        destinations=["any"],
                        services=["any"],
                        action="allow" if action == "permit" else "deny",
                        logging_enabled="log" in [t.lower() for t in tokens],
                    )
                else:
                    # ``ipv6`` is EOS's word for "any IPv6 protocol".
                    if len(tokens) > 1 and tokens[1].lower() == "ipv6":
                        tokens[1] = "ip"
                    policy = self._parse_access_list_policy(number, f"access-list {acl.name} {' '.join(tokens)}")
                seq = sequence if sequence is not None else position * 10
                policy.id = f"{acl.name}:{seq}"
                policy.name = f"{acl.name} seq {seq}"
                policy.rulebase_name = acl.name
                policy.sequence = seq
                # The export line itself: an ACL entry is one line, and the
                # report's proof index finds a rule by its exact text.
                policy.raw = text.strip()
                policy.description = acl.remarks.get(number)
                policy.enforced = bool(bindings)
                if bindings:
                    interface, direction = bindings[0]
                    policy.attached_interface = interface
                    policy.direction = direction
                policies.append(policy)
        return policies

    # ------------------------------------------------------------------
    # Inventory
    # ------------------------------------------------------------------

    def parse(self, config_text: str) -> CommonFirewallModel:
        return self.parse_inventory(config_text).contexts[0]

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        lines, blocks = eos_blocks(config_text)
        ports = read_eos_ports(blocks)
        switching = switching_device(ports, blocks)
        uses = acl_uses(blocks, ports)
        acls = read_acls(blocks)
        hostname = self._eos_hostname(config_text)
        version = self.eos_version(config_text)
        model = CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=config_hash(config_text),
            device_name=hostname,
            os_name=OS_NAME,
            os_version=version,
            device_type="Arista EOS Switch" if switching else "Arista EOS Router",
            context_name=hostname,
            context_type="device",
        )
        model.interfaces = self._interfaces(ports, blocks, switching)
        model.security_policies = self._policies(acls, uses)
        model.routes = self._eos_routes(lines)
        model.ospf = self._parse_ospf("\n".join(blocks_text(blocks)))
        self._layer2(model, blocks, switching)
        self._management(model, blocks, acls, uses)
        model.local_users = self._users(lines)
        model.aaa = self._aaa(blocks)
        model.snmp = self._snmp(blocks, uses)
        model.ntp = self._ntp(blocks)
        self._logging(model, blocks)
        model.system_settings = self._system(model, lines, blocks, hostname)
        if any(re.match(r"^mlag configuration$", block.header, re.IGNORECASE) and block.has(r"^peer-address\s") for block in blocks):
            model.high_availability = HighAvailability(enabled=True, mode="MLAG")
        return ParsedFirewallInventory(
            vendor=self.vendor,
            raw_config_hash=model.raw_config_hash,
            device_name=hostname,
            device_type=model.device_type,
            os_name=OS_NAME,
            os_version=version,
            contexts=[model],
        )

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------

    _DEVICE_HEADER = re.compile(r"^!\s*device:\s*(\S+)\s*\(([^,)]*),\s*EOS-([\w.\-]+?)\)", re.IGNORECASE | re.MULTILINE)
    _BOOT_IMAGE = re.compile(r"^!?\s*boot system flash:/?EOS(?:64)?-([\w.\-]+?)\.swi", re.IGNORECASE | re.MULTILINE)

    def eos_version(self, config_text: str) -> str | None:
        """``4.28.3M`` from the ``! device:`` header, else from the boot image.

        The header names the running image; ``boot system`` names the one the
        next reload starts, so the header wins when both are present.
        """
        header = self._DEVICE_HEADER.search(config_text)
        if header:
            return header.group(3)
        boot = self._BOOT_IMAGE.search(config_text)
        return boot.group(1) if boot else None

    def hardware_model(self, config_text: str) -> str | None:
        header = self._DEVICE_HEADER.search(config_text)
        return header.group(2).strip() if header else None

    def _eos_hostname(self, config_text: str) -> str | None:
        match = re.search(r"^hostname\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        if match:
            return match.group(1)
        header = self._DEVICE_HEADER.search(config_text)
        return header.group(1) if header else None

    # ------------------------------------------------------------------
    # Interfaces and layer 2
    # ------------------------------------------------------------------

    def _interfaces(self, ports, blocks, switching: bool) -> list[Interface]:
        channels = {
            port.name.lower(): port for port in ports if port.kind == "port-channel"
        }
        interfaces: list[Interface] = []
        for port in ports:
            interface = Interface(
                name=port.name, enabled=not port.shutdown, vrf=port.vrf, configured=port.substantive > 0
            )
            if port.address:
                interface.ip_address = port.address
                try:
                    interface.network_prefixes = [str(ipaddress.ip_interface(port.address).network)]
                except ValueError:
                    pass
            kind = port.kind
            # A VLAN interface and a routed sub-interface are named after their
            # VLAN; vlan_id is left for switch ports, as on IOS, because the
            # VLAN-binding control would otherwise ask an EOS SVI for a
            # security zone the platform does not have.
            if kind == "vlan":
                interface.interface_type = "vlan"
            elif kind == "subinterface":
                interface.interface_type = "subinterface"
                interface.parent_interface = port.name.split(".", 1)[0]
            elif kind == "loopback":
                interface.interface_type = "loopback"
            elif kind == "management":
                interface.interface_type = "management"
            elif kind == "vxlan":
                # A VXLAN tunnel interface bridges VLANs to VNIs; it has no
                # address and carries many VLANs, like a trunk.
                interface.interface_type = "switchport"
                interface.switchport_mode = "trunk"
                interface.negotiation_disabled = True
            elif port.switchable and (switching or port.substantive or port.channel_group):
                owner = channels.get(f"port-channel{port.channel_group}") if port.channel_group else None
                if owner is not None:
                    interface.parent_interface = owner.name
                if owner is not None and owner.routed:
                    interface.interface_type = "physical"
                elif switching:
                    source = owner or port
                    interface.interface_type = "switchport"
                    interface.switchport_mode = source.effective_mode()
                    # EOS has no DTP: a trunk never negotiates.
                    interface.negotiation_disabled = True
                    if interface.switchport_mode == "access":
                        interface.vlan_id = source.access_vlan or 1
                else:
                    interface.interface_type = "physical"
            else:
                interface.interface_type = "physical"
            for _, _, text in port.block.body:
                low = text.lower()
                if low == "spanning-tree portfast":
                    interface.portfast_enabled = True
                elif low == "spanning-tree bpduguard enable":
                    interface.bpdu_guard_enabled = True
                elif low == "spanning-tree guard root":
                    interface.root_guard_enabled = True
                elif low.startswith("switchport port-security") and "violation" not in low.split()[-1:]:
                    interface.port_security_enabled = True
            interfaces.append(interface)
        return interfaces

    def _layer2(self, model: CommonFirewallModel, blocks, switching: bool) -> None:
        layer2 = model.layer2
        layer2.spanning_tree_capable = switching
        disabled_guard: set[str] = set()
        for block in blocks:
            low = block.header.lower()
            if re.match(r"^spanning-tree (?:edge-port|portfast) bpduguard default$", low):
                layer2.bpdu_guard_default = True
            elif re.match(r"^spanning-tree (?:edge-port|portfast) bpdufilter default$", low):
                layer2.bpdu_filter_default = True
            elif low == "spanning-tree guard loop default":
                layer2.loop_guard_default = True
            elif re.match(r"^interface\s+\S+$", low) and block.has(r"^spanning-tree bpduguard disable$"):
                disabled_guard.add(block.header.split()[1])
        if layer2.bpdu_guard_default:
            for interface in model.interfaces:
                if interface.portfast_enabled and interface.name not in disabled_guard:
                    interface.bpdu_guard_enabled = True

    # ------------------------------------------------------------------
    # Routing
    # ------------------------------------------------------------------

    def _eos_routes(self, lines: list[str]):
        routes = []
        for raw in lines:
            if raw[:1].isspace():
                continue
            text = raw.strip()
            if text.lower().startswith(("ip route ", "ipv6 route ")):
                route = self._ios_static_route(text.split())
                if route is not None:
                    routes.append(route)
        return routes

    # ------------------------------------------------------------------
    # Management plane
    # ------------------------------------------------------------------

    def _management(self, model: CommonFirewallModel, blocks, acls: list[EosAcl], uses) -> None:
        states = management_states(blocks)
        services: set[str] = set()
        if states["ssh"].enabled:
            services.add("ssh")
        if states["telnet"].enabled:
            services.add("telnet")
        if states["api"].enabled:
            https, http, _, _ = api_protocols(blocks)
            if https:
                services.add("https")
            if http:
                services.add("http")
        if any(re.match(r"^snmp-server (community|user|group)\s", block.header, re.IGNORECASE) for block in blocks):
            services.add("snmp")
        model.management_services = sorted(services)

        by_name = {acl.name.lower(): acl for acl in acls}
        sources: set[str] = set()
        restricted_somewhere = False
        unrestricted: list[str] = []
        for key in ("ssh", "telnet", "api"):
            state = states[key]
            for vrf, on in state.vrfs.items():
                if not on:
                    continue
                acl_name = state.acls.get(vrf)
                acl = by_name.get(acl_name.lower()) if acl_name else None
                if acl is None:
                    unrestricted.append(f"{key} in VRF {vrf}")
                    continue
                restricted_somewhere = True
                sources.update(acl_sources(acl))
        # A service left without an access list in one VRF answers every
        # source there, whatever the list on another VRF says.
        if restricted_somewhere and unrestricted:
            sources.add("any")
        model.management_access = ManagementAccess(allowed_sources=sorted(sources))
        model.management_access.subnet_sources = self._subnet_admin_sources(model)

    # ------------------------------------------------------------------
    # Accounts and AAA
    # ------------------------------------------------------------------

    _USERNAME = re.compile(r"^username\s+(\S+)\s+(.*)$", re.IGNORECASE)
    _SECRET = re.compile(r"\b(?:secret|password)\s+(?:(sha512|5|0|7)\s+)?(\S+)", re.IGNORECASE)

    @staticmethod
    def _hash_type(kind: str | None, value: str) -> str:
        if value.startswith("$6$") or (kind or "").lower() == "sha512":
            return "sha512"
        if value.startswith("$5$"):
            return "sha256"
        if value.startswith("$1$") or kind == "5":
            return "md5"
        if kind == "7":
            return "type7"
        return "plaintext"

    def _users(self, lines: list[str]) -> list[LocalUser]:
        users: dict[str, LocalUser] = {}
        for raw in lines:
            if raw[:1].isspace():
                continue
            text = raw.strip()
            match = self._USERNAME.match(text)
            if match:
                name, rest = match.group(1), match.group(2)
                user = users.setdefault(name, LocalUser(name=name, authentication="local"))
                if privilege := re.search(r"\bprivilege\s+(\d+)", rest, re.IGNORECASE):
                    user.privilege = privilege.group(1)
                elif (role := re.search(r"\brole\s+(\S+)", rest, re.IGNORECASE)) and user.privilege is None:
                    user.privilege = role.group(1)
                if re.search(r"\bnopassword\b", rest, re.IGNORECASE):
                    user.password_set = False
                    user.password_hash_type = None
                elif secret := self._SECRET.search(rest):
                    user.password_set = True
                    user.password_hash_type = self._hash_type(secret.group(1), secret.group(2))
                continue
            # The Linux root account: off with 'no aaa root' (the default).
            root = re.match(r"^aaa root (?:secret|password)\s+(?:(sha512|5|0)\s+)?(\S+)", text, re.IGNORECASE)
            if root:
                users["root"] = LocalUser(
                    name="root",
                    authentication="local",
                    password_set=True,
                    privilege="15",
                    password_hash_type=self._hash_type(root.group(1), root.group(2)),
                )
            elif re.match(r"^aaa root nopassword$", text, re.IGNORECASE):
                users["root"] = LocalUser(name="root", authentication="local", password_set=False, privilege="15")
        return list(users.values())

    def _aaa(self, blocks) -> AaaSettings:
        radius: set[str] = set()
        tacacs: set[str] = set()
        methods: list[str] = []
        for block in blocks:
            header = block.header
            low = header.lower()
            if re.match(r"^tacacs-server host \S+", low):
                tacacs.add(header.split()[2])
            elif re.match(r"^radius-server host \S+", low):
                radius.add(header.split()[2])
            elif low.startswith("aaa group server tacacs+"):
                tacacs.update(text.split()[1] for _, _, text in block.body if text.lower().startswith("server "))
            elif low.startswith("aaa group server radius"):
                radius.update(text.split()[1] for _, _, text in block.body if text.lower().startswith("server "))
            elif low.startswith(("aaa authentication", "aaa authorization", "aaa accounting")):
                methods.append(header)
        return AaaSettings(
            radius_servers=sorted(radius),
            tacacs_servers=sorted(tacacs),
            authentication_methods=methods,
        )

    # ------------------------------------------------------------------
    # SNMP, NTP, logging
    # ------------------------------------------------------------------

    def _snmp(self, blocks, uses) -> SnmpSettings:
        settings = SnmpSettings(file_transfer_control_exported=False)
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        access: list[str] = []
        unprivate: list[str] = []
        for block in blocks:
            header = block.header
            low = header.lower()
            if not low.startswith("snmp-server "):
                continue
            tokens = header.split()
            if low.startswith("snmp-server community ") and len(tokens) > 2:
                communities.add(tokens[2])
                versions.update({"v1", "v2c"})
                if any(token.lower() in uses.snmp for token in tokens[3:]):
                    access.append(header)
            elif low.startswith("snmp-server user "):
                if " v3" in f" {low}":
                    versions.add("v3")
                elif re.search(r"\sv2c\b", low):
                    versions.add("v2c")
                elif re.search(r"\sv1\b", low):
                    versions.add("v1")
            elif low.startswith("snmp-server group "):
                if re.search(r"\sv3\b", low):
                    versions.add("v3")
                if view := re.search(r"\bread\s+(\S+)", header):
                    views.add(view.group(1))
            elif low.startswith("snmp-server view ") and len(tokens) > 2:
                views.add(tokens[2])
            elif re.match(r"^snmp-server (?:ipv4|ipv6) access-list\s", low):
                access.append(header)
            elif m := re.match(r"^snmp-server host (\S+)(?:\s+vrf\s+\S+)?(?:\s+(?:traps|informs))?\s+version\s+(\S+)(?:\s+(noauth|auth|priv))?", low):
                version = m.group(2)
                if version == "3" and m.group(3) in {"noauth", "auth"}:
                    unprivate.append(f"{tokens[2]} ({m.group(3)})")
        settings.enabled = bool(communities) or "v3" in versions or any(
            re.match(r"^snmp-server (user|group)\s", block.header, re.IGNORECASE) for block in blocks
        )
        settings.versions = sorted(versions)
        settings.communities = sorted(communities)
        settings.views = sorted(views)
        settings.access_lists = access
        settings.v3_targets_without_privacy = sorted(set(unprivate))
        return settings

    _NTP_SERVER = re.compile(r"^ntp server\s+(?:vrf\s+\S+\s+)?(\S+)(.*)$", re.IGNORECASE)

    def _ntp(self, blocks) -> NtpSettings:
        servers: list[str] = []
        keyed: list[str] = []
        authenticate = False
        trusted: set[str] = set()
        for block in blocks:
            header = block.header
            low = header.lower()
            if re.match(r"^ntp authenticate\b", low):
                authenticate = True
            elif m := re.match(r"^ntp trusted-key\s+(\S+)", low):
                trusted.update(re.split(r"[,\-]", m.group(1)))
                trusted.add(m.group(1))
            elif m := self._NTP_SERVER.match(header):
                servers.append(m.group(1))
                key = re.search(r"\bkey\s+(\d+)", m.group(2), re.IGNORECASE)
                if key:
                    keyed.append((m.group(1), key.group(1)))
        authenticated = sorted(
            {server for server, key in keyed if authenticate and (not trusted or key in trusted or self._in_ranges(key, trusted))}
        )
        return NtpSettings(
            enabled=bool(servers),
            servers=servers,
            authentication_enabled=authenticate and bool(keyed),
            authenticated_servers=authenticated,
            server_authentication_exported=True,
        )

    @staticmethod
    def _in_ranges(key: str, trusted: set[str]) -> bool:
        for item in trusted:
            for part in item.split(","):
                low, _, high = part.partition("-")
                if low.isdigit() and high.isdigit() and int(low) <= int(key) <= int(high):
                    return True
        return False

    def _logging(self, model: CommonFirewallModel, blocks) -> None:
        destinations: list[str] = []
        severities: dict[str, int] = {}
        logging_off = False
        for block in blocks:
            header = block.header
            low = header.lower()
            if m := re.match(r"^logging(?:\s+vrf\s+\S+)?\s+host\s+(\S+)", low):
                destinations.append(header)
            elif low == "no logging on":
                logging_off = True
            elif m := re.match(r"^logging\s+(trap|buffered)(?:\s+\d{3,})?\s+(\S+)$", low):
                level = m.group(2)
                value = _SEVERITY_NAMES.get(level, int(level) if level.isdigit() else None)
                if value is not None:
                    severities[m.group(1)] = value
        model.logging = LoggingSettings(enabled=bool(destinations) and not logging_off, destinations=destinations[:5])
        model.syslog.severities = severities

    # ------------------------------------------------------------------
    # System
    # ------------------------------------------------------------------

    def _system(self, model: CommonFirewallModel, lines: list[str], blocks, hostname: str | None) -> SystemSettings:
        settings = SystemSettings(hostname=hostname)
        found = banners(lines)
        if "login" in found:
            settings.pre_login_banner = found["login"][1] or None
        if "motd" in found:
            settings.post_login_banner = found["motd"][1] or None

        states = management_states(blocks)
        by_header = {block.header.lower(): block for block in blocks}
        timeouts: list[int] = []
        missing: list[str] = []
        sessions = [("management console", True), ("management ssh", states["ssh"].enabled), ("management telnet", states["telnet"].enabled)]
        for header, in_use in sessions:
            if not in_use:
                continue
            block = by_header.get(header)
            value = None
            if block is not None:
                for _, text in direct_body(block):
                    if m := re.match(r"^idle-timeout\s+(\d+)", text, re.IGNORECASE):
                        value = int(m.group(1))
            if value:
                timeouts.append(value)
            else:
                missing.append(header)
        settings.admin_timeout_minutes = max(timeouts) if timeouts else None
        settings.admin_lines_without_timeout = missing

        for block in blocks:
            if m := re.match(r"^aaa authentication policy lockout failure\s+(\d+)", block.header, re.IGNORECASE):
                settings.password_policy_settings.lockout_threshold = int(m.group(1))
        security = by_header.get("management security")
        if security is not None:
            for _, text in direct_body(security):
                if m := re.match(r"^password minimum length\s+(\d+)", text, re.IGNORECASE):
                    settings.password_policy_settings.exported = True
                    settings.password_policy_settings.minimum_length = int(m.group(1))
                    settings.password_policy = text
        return settings


def blocks_text(blocks) -> list[str]:
    """Re-render blocks as text for the inherited line-based readers."""
    rendered: list[str] = []
    for block in blocks:
        rendered.append(block.header)
        rendered.extend(" " * indent + text for _, indent, text in block.body)
    return rendered
