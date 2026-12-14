import ipaddress
import re

from frr.application.platform_defaults import evaluate_platform_defaults
from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
    ParsedFirewallInventory,
)
from frr.infrastructure.parsers.cisco_asa.parser import CiscoAsaParser


class CiscoIosParser(CiscoAsaParser):
    """Parser for Cisco IOS, IOS-XE and NX-OS switches and routers.

    IOS and ASA share access-list and interface syntax, so IOS configurations
    were previously handled by the ASA parser and reported as ASA firewalls.
    That mislabels the device and assesses a switch against firewall
    benchmarks.  Detection keys on constructs that exist only on IOS
    (``switchport``, ``spanning-tree``) together with the absence of the ASA
    markers ``nameif`` and ``ASA Version``.

    NX-OS is handled here rather than in a parser of its own because it shares
    the interface, user and routing syntax; only the access-list layout, the
    version string and the spanning-tree keywords differ.  Those three
    differences were enough to lose an entire rulebase: a real Nexus export
    (``NXOS-SW-02``, NX-OS 10.3(6)) produced zero security policies from
    two access lists, one of which ended ``permit ip any any``.
    """

    vendor = FirewallVendor.CISCO_IOS
    plugin_name = "cisco_ios"
    capabilities = {
        "security_policies": True,
        "interfaces": True,
        "management": True,
        "switching": True,
    }

    _IOS_MARKERS = ("switchport", "spanning-tree", "ip access-list", "line vty")
    _ASA_MARKERS = ("nameif", "asa version")
    #: Constructs that appear on NX-OS and on no other Cisco platform.  ``vdc``
    #: and ``feature`` are NX-OS only; ``boot nxos`` names the image.
    _NXOS_MARKERS = (
        re.compile(r"^\s*vdc\s+\S+\s+id\s+\d+", re.IGNORECASE | re.MULTILINE),
        re.compile(r"^\s*feature\s+\S+", re.IGNORECASE | re.MULTILINE),
        re.compile(r"^\s*boot\s+nxos\b", re.IGNORECASE | re.MULTILINE),
        re.compile(r"\bnx-?os\b", re.IGNORECASE),
        re.compile(r"^\s*switchname\s+\S+", re.IGNORECASE | re.MULTILINE),
    )

    _ASA_PLATFORM = False

    def __init__(self) -> None:
        super().__init__()
        self.vendor = FirewallVendor.CISCO_IOS

    def can_parse(self, config_text: str) -> bool:
        lowered = config_text.lower()
        if any(marker in lowered for marker in self._ASA_MARKERS):
            return False
        return any(marker in lowered for marker in self._IOS_MARKERS)

    # ------------------------------------------------------------------
    # Named access lists
    # ------------------------------------------------------------------

    #: ``ip access-list NAME`` opens a block whose entries are indented and may
    #: carry a sequence number.  IOS spells the same construct ``ip access-list
    #: extended NAME``; NX-OS omits the keyword.  Both are flattened.
    _NAMED_ACL_HEADER = re.compile(
        r"^(?:ip|ipv6|mac)\s+access-list\s+(?:extended\s+|standard\s+)?(\S+)\s*$",
        re.IGNORECASE,
    )
    _NAMED_ACL_ENTRY = re.compile(
        r"^\s+(?:(\d+)\s+)?(permit|deny)\s+(.*\S)\s*$", re.IGNORECASE
    )
    #: Lines that sit inside an access-list block but are not rules.
    _NAMED_ACL_NOISE = re.compile(
        r"^\s+(?:remark|statistics|fragments|description)\b", re.IGNORECASE
    )

    def _flatten_named_acls(self, config_text: str) -> str:
        """Rewrite indented named access lists into the flat ``access-list`` form.

        The rulebase reader understands only ``access-list NAME permit ...``,
        the single-line form used by numbered IOS lists and by the ASA.  Every
        named list -- the only form NX-OS emits, and the modern form on IOS --
        was therefore skipped in full.  Flattening here rather than in the
        rulebase reader keeps one ACL grammar in the codebase and lets the
        existing management-ACL reclassification, sequence numbering and
        interface binding work unchanged.

        The original block is left in place: nothing else reads it, and keeping
        it means an ``access-class`` or ``ip access-group`` reference still
        resolves against the text a later pass sees.
        """
        flattened: list[str] = []
        current: str | None = None
        for raw in config_text.splitlines():
            header = self._NAMED_ACL_HEADER.match(raw)
            if header:
                current = header.group(1)
                flattened.append(raw)
                continue
            if current is None:
                flattened.append(raw)
                continue
            # A line that starts in column zero closes the block.
            if raw.strip() and not raw[:1].isspace():
                current = None
                flattened.append(raw)
                continue
            entry = self._NAMED_ACL_ENTRY.match(raw)
            if entry and not self._NAMED_ACL_NOISE.match(raw):
                sequence, action, body = entry.groups()
                flattened.append(raw)
                # The sequence number is preserved as an ASA-style ``line N`` so
                # rule ordering survives; the rulebase reader already knows it.
                prefix = f"access-list {current}"
                if sequence:
                    prefix = f"{prefix} line {sequence}"
                flattened.append(f"{prefix} {action.lower()} {body}")
                continue
            flattened.append(raw)
        return "\n".join(flattened)

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        return super().count_raw_policy_entries(self._flatten_named_acls(config_text))

    # ------------------------------------------------------------------
    # Inventory
    # ------------------------------------------------------------------

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        flattened = self._flatten_named_acls(config_text)
        inventory = super().parse_inventory(flattened)
        inventory.vendor = self.vendor
        is_nxos = self._is_nxos(config_text)
        inventory.os_name = "Cisco NX-OS" if is_nxos else "Cisco IOS"
        inventory.os_version = self._platform_version(config_text, is_nxos) or inventory.os_version
        inventory.device_type = self._device_type(inventory.contexts, is_nxos)
        for context in inventory.contexts:
            context.vendor = self.vendor
            context.os_name = inventory.os_name
            context.os_version = inventory.os_version
            context.device_type = inventory.device_type
            context.layer2.spanning_tree_capable = True
            self._parse_layer2_settings(context, config_text)
            self._parse_nxos_interfaces(context, config_text)
            self._annotate_password_hashes(context, config_text, is_nxos)
            self._parse_admin_lines(context, config_text)
            self._parse_device_services(context, config_text)
            context.platform_default_states = [
                state.model_dump()
                for state in evaluate_platform_defaults(
                    self.vendor.value, inventory.os_name, config_text
                )
            ]
        return inventory

    def _is_nxos(self, config_text: str) -> bool:
        return any(marker.search(config_text) for marker in self._NXOS_MARKERS)

    def _device_type(self, contexts: list[CommonFirewallModel], is_nxos: bool) -> str:
        switching = any(
            interface.interface_type == "switchport"
            for context in contexts
            for interface in context.interfaces
        )
        if is_nxos:
            return "Cisco Nexus Switch" if switching else "Cisco Nexus Router"
        return "Cisco IOS Switch" if switching else "Cisco IOS Router"

    _IOS_VERSION = re.compile(r"^version\s+([\d.]+)", re.IGNORECASE | re.MULTILINE)
    #: NX-OS writes ``version 10.3(6) Bios:version 05.51``.  The maintenance
    #: release lives in the parentheses, so a ``[\\d.]+`` capture returned
    #: "10.3" and every NVD lookup asked about the wrong release.
    _NXOS_VERSION = re.compile(
        r"^version\s+(\d+\.\d+\([^)\s]+\)[A-Za-z0-9]*)", re.IGNORECASE | re.MULTILINE
    )

    def _platform_version(self, config_text: str, is_nxos: bool) -> str | None:
        if is_nxos:
            match = self._NXOS_VERSION.search(config_text)
            if match:
                return match.group(1)
        match = self._IOS_VERSION.search(config_text)
        return match.group(1) if match else None

    # ------------------------------------------------------------------
    # Layer 2
    # ------------------------------------------------------------------

    def _parse_layer2_settings(self, model: CommonFirewallModel, config_text: str) -> None:
        for raw in config_text.splitlines():
            line = raw.strip().lower()
            # IOS: 'spanning-tree portfast [edge] bpduguard default'
            # NX-OS: 'spanning-tree port type edge bpduguard default'
            if re.match(r"spanning-tree\s+portfast\s+(?:edge\s+)?bpduguard\s+default$", line):
                model.layer2.bpdu_guard_default = True
            elif re.match(r"spanning-tree\s+port\s+type\s+edge\s+bpduguard\s+default$", line):
                model.layer2.bpdu_guard_default = True
            elif re.match(r"spanning-tree\s+portfast\s+(?:edge\s+)?bpdufilter\s+default$", line):
                model.layer2.bpdu_filter_default = True
            elif re.match(r"spanning-tree\s+port\s+type\s+edge\s+bpdufilter\s+default$", line):
                model.layer2.bpdu_filter_default = True
            elif re.match(r"spanning-tree\s+portfast\s+(?:edge\s+)?default$", line):
                model.layer2.portfast_default = True
            elif re.match(r"spanning-tree\s+port\s+type\s+edge\s+default$", line):
                model.layer2.portfast_default = True
            elif re.match(r"spanning-tree\s+loopguard\s+default$", line):
                model.layer2.loop_guard_default = True

    # ------------------------------------------------------------------
    # Interfaces
    # ------------------------------------------------------------------

    _INTERFACE_HEADER = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)
    _NXOS_ADDRESS = re.compile(
        r"^ip(?:v6)?\s+address\s+(\S+/\d+)", re.IGNORECASE
    )
    _ROOT_GUARD = re.compile(r"^spanning-tree\s+guard\s+root\b", re.IGNORECASE)
    _PORT_TYPE_EDGE = re.compile(
        r"^spanning-tree\s+port\s+type\s+edge(?:\s+trunk)?\s*$", re.IGNORECASE
    )
    _NXOS_BPDU_GUARD = re.compile(
        r"^spanning-tree\s+bpduguard\s+enable\b", re.IGNORECASE
    )
    #: Lines that do not amount to configuring a port.  A block whose only
    #: content is ``no shutdown`` is an unused port someone left enabled, which
    #: is the finding -- not a layer-3 interface whose address failed to parse.
    _NON_SUBSTANTIVE = re.compile(
        r"^(?:no\s+)?shutdown\s*$|^description\b", re.IGNORECASE
    )

    def _parse_nxos_interfaces(self, model: CommonFirewallModel, config_text: str) -> None:
        """Record the per-port settings the ASA reader does not know.

        Three of them matter to a switch review and none survived the shared
        reader: NX-OS states an address as ``ip address A/len`` in one token, so
        no connected prefix was derived; ``spanning-tree guard root`` and
        ``spanning-tree port type edge`` are the NX-OS spellings of guards the
        reader only recognised in their IOS form; and an ``interface`` block with
        no body at all is an unconfigured port, which is not the same as a
        layer-3 interface whose address failed to parse.
        """
        interfaces = {interface.name: interface for interface in model.interfaces}
        current = None
        body = 0
        for raw in config_text.splitlines():
            header = self._INTERFACE_HEADER.match(raw)
            if header:
                if current is not None:
                    current.configured = body > 0
                current = interfaces.get(header.group(1))
                body = 0
                continue
            if current is None:
                continue
            if raw.strip() and not raw[:1].isspace():
                current.configured = body > 0
                current = None
                continue
            line = raw.strip()
            if not line:
                continue
            if not self._NON_SUBSTANTIVE.match(line):
                body += 1
            address = self._NXOS_ADDRESS.match(line)
            if address:
                try:
                    current.network_prefixes = [
                        str(ipaddress.ip_interface(address.group(1)).network)
                    ]
                except ValueError:
                    pass
                continue
            if self._ROOT_GUARD.match(line):
                current.root_guard_enabled = True
                continue
            if self._PORT_TYPE_EDGE.match(line):
                current.portfast_enabled = True
                continue
            if self._NXOS_BPDU_GUARD.match(line):
                current.bpdu_guard_enabled = True
        if current is not None:
            current.configured = body > 0

    # ------------------------------------------------------------------
    # Accounts
    # ------------------------------------------------------------------

    #: ``username NAME password 5 $5$...`` (NX-OS) and ``username NAME secret 9
    #: $9$...`` / ``password 7 0205065E`` (IOS).  The digit is Cisco's algorithm
    #: type, and it is the whole finding: type 7 is reversible by design and,
    #: on IOS, type 5 is MD5-crypt.  On NX-OS type 5 is SHA-256-crypt (the hash
    #: itself starts ``$5$``), so the same digit is not the same weakness.
    #: IOS commonly writes the privilege first: ``username x privilege 15
    #: secret 5 ...``.  Requiring the secret straight after the name read that
    #: form -- the usual one -- as stating no algorithm at all.
    _HASHED_SECRET = re.compile(
        r"^username\s+(\S+)(?:\s+privilege\s+\d+)?\s+(?:password|secret)\s+(\d+)\s+\S", re.IGNORECASE
    )
    _PLAIN_SECRET = re.compile(
        r"^username\s+(\S+)(?:\s+privilege\s+\d+)?\s+(?:password|secret)\s+(?!\d+\s)\S", re.IGNORECASE
    )
    _ROLE = re.compile(r"\brole\s+(\S+)", re.IGNORECASE)

    _HASH_NAMES = {
        "0": "plaintext",
        "5": "type5",
        "7": "type7",
        "8": "type8",
        "9": "type9",
    }

    _HASH_VALUE = re.compile(
        r"^username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:password|secret)\s+\d+\s+(\S+)", re.IGNORECASE
    )

    def _annotate_password_hashes(
        self, model: CommonFirewallModel, config_text: str, is_nxos: bool = False
    ) -> None:
        users = {user.name: user for user in model.local_users}
        for raw in config_text.splitlines():
            line = raw.strip()
            hashed = self._HASHED_SECRET.match(line)
            if hashed:
                user = users.get(hashed.group(1))
                if user is not None:
                    user.password_hash_type = self._HASH_NAMES.get(
                        hashed.group(2), f"type{hashed.group(2)}"
                    )
                    value = self._HASH_VALUE.match(line)
                    crypt = value.group(1) if value else ""
                    # The crypt prefix names the algorithm outright; the
                    # platform decides only when the hash does not say.
                    if hashed.group(2) == "5" and (
                        crypt.startswith("$5$") or (is_nxos and not crypt.startswith("$1$"))
                    ):
                        user.password_hash_type = "sha256"
            elif self._PLAIN_SECRET.match(line):
                user = users.get(self._PLAIN_SECRET.match(line).group(1))
                if user is not None and user.password_hash_type is None:
                    user.password_hash_type = "plaintext"
            # NX-OS states authorisation as a role, not a privilege level.
            role = self._ROLE.search(line)
            if role and line.lower().startswith("username "):
                user = users.get(line.split()[1])
                if user is not None and user.privilege is None:
                    user.privilege = role.group(1)

    # ------------------------------------------------------------------
    # Administrative lines
    # ------------------------------------------------------------------

    _LINE_HEADER = re.compile(r"^line\s+(\S+(?:\s+\d+(?:\s+\d+)?)?)\s*$", re.IGNORECASE)
    _EXEC_TIMEOUT = re.compile(r"^exec-timeout\s+(\d+)", re.IGNORECASE)

    def _parse_admin_lines(self, model: CommonFirewallModel, config_text: str) -> None:
        """Record which administrative lines set no idle timeout.

        A Cisco device sets ``exec-timeout`` per line.  The shared reader keeps
        one device-wide value, so a config with ``exec-timeout`` on ``line vty``
        and nothing on ``line console`` -- the usual shape of the defect --
        looked fully compliant.
        """
        missing: list[str] = []
        current: str | None = None
        has_timeout = False
        for raw in config_text.splitlines():
            header = self._LINE_HEADER.match(raw.strip()) if not raw[:1].isspace() else None
            if header:
                if current and not has_timeout:
                    missing.append(current)
                current = f"line {header.group(1)}"
                has_timeout = False
                continue
            if current is None:
                continue
            if raw.strip() and not raw[:1].isspace():
                if not has_timeout:
                    missing.append(current)
                current = None
                continue
            timeout = self._EXEC_TIMEOUT.match(raw.strip())
            if timeout:
                # ``exec-timeout 0`` disables the timeout entirely; it is the
                # same exposure as omitting the command.
                has_timeout = int(timeout.group(1)) > 0
        if current and not has_timeout:
            missing.append(current)
        model.system_settings.admin_lines_without_timeout = missing

    # ------------------------------------------------------------------
    # Device services: NTP, SNMP targets, syslog severity, name resolution
    # ------------------------------------------------------------------

    #: ``ntp server 10.1.1.141 use-vrf default`` -- no ``key`` means this
    #: source is unauthenticated whatever the device-wide setting says.
    _NTP_SERVER = re.compile(r"^ntp\s+(?:server|peer)\s+(\S+)(?P<rest>.*)$", re.IGNORECASE)
    _NTP_KEY = re.compile(r"\bkey\s+\d+", re.IGNORECASE)
    #: ``snmp-server host H traps version 3 auth USER`` -- the word before the
    #: user names the security level the target negotiates.
    _SNMP_V3_TARGET = re.compile(
        r"^snmp-server\s+host\s+(\S+)\s+(?:traps?|informs?)\s+version\s+3\s+(noauth|auth|priv)\b",
        re.IGNORECASE,
    )
    _SNMP_TFTP_LIST = re.compile(r"^snmp-server\s+tftp-server-list\b", re.IGNORECASE)
    #: ``logging monitor 6``, ``logging console 7``, ``logging level FAC 5``.
    _SYSLOG_SEVERITY = re.compile(
        r"^logging\s+(monitor|console|buffered|module|linecard)\s+(\d)\s*$", re.IGNORECASE
    )
    _SYSLOG_LEVEL = re.compile(r"^logging\s+level\s+(\S+)\s+(\d)\s*$", re.IGNORECASE)
    #: NX-OS ``logging server 10.3.70.152 [level] [use-vrf V]``.  With no level
    #: the server receives severity 5 and below (NX-OS default), which drops
    #: the severity-6 failed-login records.
    _SYSLOG_SERVER = re.compile(r"^logging\s+server\s+(\S+)(?:\s+([0-7])\b)?", re.IGNORECASE)
    #: ``ip domain-lookup`` and the IOS-XE 16+ spelling ``ip domain lookup``.
    _DOMAIN_LOOKUP = re.compile(r"^(no\s+)?ip\s+domain[-\s]lookup\s*$", re.IGNORECASE)

    def _parse_device_services(self, model: CommonFirewallModel, config_text: str) -> None:
        authenticated: list[str] = []
        unprivate: list[str] = []
        # ``logging trap|buffered|console|monitor`` were read by the shared
        # Cisco reader, by level name or number; this adds the NX-OS forms.
        severities: dict[str, int] = dict(model.syslog.severities)
        for raw in config_text.splitlines():
            line = raw.strip()
            server = self._NTP_SERVER.match(line)
            if server and self._NTP_KEY.search(server.group("rest")):
                authenticated.append(server.group(1))
                continue
            target = self._SNMP_V3_TARGET.match(line)
            if target:
                level = target.group(2).lower()
                if level != "priv":
                    unprivate.append(f"{target.group(1)} ({level})")
                continue
            if self._SNMP_TFTP_LIST.match(line):
                model.snmp.file_transfer_restricted = True
                continue
            severity = self._SYSLOG_SEVERITY.match(line)
            if severity:
                severities[severity.group(1).lower()] = int(severity.group(2))
                continue
            server_match = self._SYSLOG_SERVER.match(line)
            if server_match:
                level = server_match.group(2)
                severities[f"server {server_match.group(1)}"] = int(level) if level else 5
                continue
            level_match = self._SYSLOG_LEVEL.match(line)
            if level_match:
                severities[level_match.group(1).lower()] = int(level_match.group(2))
                continue
            lookup = self._DOMAIN_LOOKUP.match(line)
            if lookup:
                model.logging.dns_lookup_enabled = lookup.group(1) is None
        model.ntp.authenticated_servers = sorted(set(authenticated))
        model.ntp.server_authentication_exported = True
        model.snmp.file_transfer_control_exported = True
        model.snmp.v3_targets_without_privacy = sorted(set(unprivate))
        model.syslog.severities = severities
        model.management_access.subnet_sources = self._subnet_admin_sources(model)

    _CIDR = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})")

    def _subnet_admin_sources(self, model: CommonFirewallModel) -> list[str]:
        """Administrative sources that are a range rather than a single host.

        ``access-class`` restricting management to thirteen ``/32`` hosts and
        one ``/27`` is not the same control as thirteen hosts: the ``/27``
        admits thirty more addresses, and the host entries beside it show the
        intent was per-host.
        """
        subnets: list[str] = []
        for source in model.management_access.allowed_sources:
            match = self._CIDR.search(source)
            if match and int(match.group(2)) < 32:
                subnets.append(f"{match.group(1)}/{match.group(2)}")
        return sorted(set(subnets))
