"""Helpers shared by the ArubaOS-Switch (ProCurve) and AOS-CX readers.

Both operating systems write port lists as ranges (``1-20,A1-A4``,
``1/1/1-1/1/24``), quote or do not quote names, and spell access-list entries
in a Cisco-like grammar with their own address forms.  Everything here is pure
text handling; what a statement *means* on each platform lives in
``procurve.py`` and ``aoscx.py``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from frr.domain.common_model import HardeningItem, SecurityPolicy

# --------------------------------------------------------------------------- #
# Text


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def natural_key(name: str) -> tuple:
    return tuple(int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", name))


def expand_ports(text: str) -> list[str]:
    """``1-3,A1-A2,1/1/1-1/1/3,Trk1`` -> each port name, in order.

    A range only expands when both ends share the same prefix (``A1-A24``,
    ``1/1-1/48``) or the upper end is a bare number; anything else is kept as
    written rather than guessed at.
    """
    ports: list[str] = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        if "-" in part:
            low, _, high = part.partition("-")
            low_match = re.match(r"^(.*?)(\d+)$", low)
            high_match = re.match(r"^(.*?)(\d+)$", high)
            if low_match and high_match and high_match.group(1) in ("", low_match.group(1)):
                start, end = int(low_match.group(2)), int(high_match.group(2))
                if 0 <= end - start < 1024:
                    ports.extend(f"{low_match.group(1)}{n}" for n in range(start, end + 1))
                    continue
        ports.append(part)
    return ports


def mask_banners(lines: list[str]) -> list[str]:
    """Blank the body of multi-line banners, keeping line numbers.

    ArubaOS-Switch writes ``banner motd "first line`` and continues the quoted
    text on column-zero lines; AOS-CX writes ``banner motd !`` and ends at a
    line holding only the delimiter.  Either way the text lines would otherwise
    read as top-level statements.
    """
    masked = list(lines)
    index = 0
    while index < len(masked):
        line = masked[index].strip()
        quoted = re.match(r'^banner\s+(motd|exec|login)\s+"(.*)$', line, re.IGNORECASE)
        delimited = re.match(r"^banner\s+(motd|exec|login)\s+(\S)\s*$", line, re.IGNORECASE)
        if quoted and quoted.group(2).count('"') == 0:
            index += 1
            while index < len(masked):
                closing = '"' in masked[index]
                masked[index] = ""
                index += 1
                if closing:
                    break
            continue
        if delimited and delimited.group(2) != '"':
            delimiter = delimited.group(2)
            index += 1
            while index < len(masked):
                closing = masked[index].strip().endswith(delimiter)
                masked[index] = ""
                index += 1
                if closing:
                    break
            continue
        index += 1
    return masked


def banner_text(lines: list[str], kind: str) -> tuple[int, str] | None:
    """(line number, text) of ``banner <kind>``, whichever form it takes."""
    for index, raw in enumerate(lines):
        line = raw.strip()
        match = re.match(rf'^banner\s+{kind}\s+(.*)$', line, re.IGNORECASE)
        if not match:
            continue
        rest = match.group(1).strip()
        if rest.startswith('"'):
            body = rest[1:]
            if body.endswith('"'):
                return index + 1, body[:-1]
            collected = [body]
            for follow in lines[index + 1:]:
                if '"' in follow:
                    collected.append(follow.split('"', 1)[0])
                    break
                collected.append(follow)
            return index + 1, "\n".join(collected).strip()
        if len(rest) == 1:
            collected = []
            for follow in lines[index + 1:]:
                if follow.strip().endswith(rest):
                    collected.append(follow.strip()[:-1])
                    break
                collected.append(follow)
            return index + 1, "\n".join(collected).strip()
        return index + 1, rest
    return None


# --------------------------------------------------------------------------- #
# Hardening items


def item(subject: str, detail: str, number: int | None, lines: list[str]) -> HardeningItem:
    return HardeningItem(
        subject=subject,
        detail=detail,
        line_number=number,
        line=lines[number - 1].strip() if number and number <= len(lines) else None,
    )


def sample(names: list[str], limit: int = 5) -> str:
    shown = ", ".join(names[:limit])
    return f"{shown} and {len(names) - limit} more" if len(names) > limit else shown


@dataclass
class VlanFeature:
    """Where a per-VLAN protection (DHCP snooping, ARP inspection) is turned on."""

    global_line: tuple[int, str] | None
    #: The global switch is not part of the feature on this platform.
    needs_global: bool = True
    vlans: set[int] = field(default_factory=set)
    vlan_lines: list[int] = field(default_factory=list)


def vlan_coverage(
    feature: str,
    state: VlanFeature,
    access: list[tuple[str, int, int]],
    anchor: int | None,
    lines: list[str],
    global_command: str,
    vlan_command: str,
    extra: str,
) -> list[HardeningItem]:
    """Items for access VLANs a per-VLAN protection leaves out.

    ``access`` is ``(port, VLAN, line)`` for every enabled access port.
    """
    if not access:
        return []
    access_vlans = sorted({vlan for _, vlan, _ in access})
    ports = [name for name, _, _ in access]
    if state.global_line is None and not state.vlans:
        return [item(
            "not configured",
            f"{feature} is not configured. The switch has {len(access)} enabled access ports in VLAN(s) "
            f"{sample([str(v) for v in access_vlans])} (for example {sample(ports, 3)}){extra}",
            anchor, lines)]
    if not state.vlans:
        return [item(
            "no VLAN named",
            f"'{state.global_line[1]}' is enabled globally but no VLAN is named with '{vlan_command}', so no access "
            f"VLAN is protected (access VLANs: {sample([str(v) for v in access_vlans])}).",
            state.global_line[0], lines)]
    if state.needs_global and state.global_line is None:
        return [item(
            "global switch",
            f"VLANs are listed for {feature} but the global '{global_command}' command is missing, so the feature "
            "is not running.",
            state.vlan_lines[0], lines)]
    missing = [vlan for vlan in access_vlans if vlan not in state.vlans]
    if not missing:
        return []
    return [item(
        "VLAN " + sample([str(v) for v in missing]),
        f"{feature} protects VLAN(s) {sample([str(v) for v in sorted(state.vlans)])} but not access VLAN(s) "
        f"{sample([str(v) for v in missing])}, which carry enabled access ports.",
        state.vlan_lines[0], lines)]


# --------------------------------------------------------------------------- #
# Access-list entries

_PORT_NAMES = {
    "ftp-data": "20", "ftp": "21", "ssh": "22", "telnet": "23", "smtp": "25", "domain": "53", "dns": "53",
    "bootps": "67", "bootpc": "68", "tftp": "69", "www": "80", "http": "80", "pop3": "110", "ntp": "123",
    "snmp": "161", "snmptrap": "162", "bgp": "179", "ldap": "389", "https": "443", "syslog": "514",
}
_PROTOCOLS = {"ip", "any", "tcp", "udp", "icmp", "igmp", "gre", "esp", "ah", "ospf", "pim", "vrrp", "sctp"}


def _port(value: str) -> str:
    return _PORT_NAMES.get(value.lower(), value)


def _is_dotted(value: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value))


def _address(tokens: list[str], index: int, wildcard: bool) -> tuple[str, int]:
    """One address operand; returns the normalised value and the next index."""
    token = tokens[index].lower()
    if token == "any":
        return "any", index + 1
    if token == "host" and index + 1 < len(tokens):
        return tokens[index + 1], index + 2
    value = tokens[index]
    if "/" in value:
        address, _, mask = value.partition("/")
        if _is_dotted(mask):
            try:
                network = ipaddress.ip_network(f"{address}/{mask}", strict=False)
                return (address if network.prefixlen == 32 else str(network)), index + 1
            except ValueError:
                return value, index + 1
        try:
            network = ipaddress.ip_network(value, strict=False)
            return (address if network.prefixlen == network.max_prefixlen else str(network)), index + 1
        except ValueError:
            return value, index + 1
    if _is_dotted(value) and index + 1 < len(tokens) and _is_dotted(tokens[index + 1]) and wildcard:
        mask = tokens[index + 1]
        if mask == "255.255.255.255":
            return "any", index + 2
        try:
            inverted = ".".join(str(255 - int(octet)) for octet in mask.split("."))
            network = ipaddress.ip_network(f"{value}/{inverted}", strict=False)
            return (value if network.prefixlen == 32 else str(network)), index + 2
        except ValueError:
            return f"{value} {mask}", index + 2
    return value, index + 1


def _ports(tokens: list[str], index: int) -> tuple[str | None, int]:
    if index >= len(tokens):
        return None, index
    op = tokens[index].lower()
    if op == "eq" and index + 1 < len(tokens):
        return _port(tokens[index + 1]), index + 2
    if op == "range" and index + 2 < len(tokens):
        return f"{_port(tokens[index + 1])}-{_port(tokens[index + 2])}", index + 3
    if op == "gt" and index + 1 < len(tokens) and _port(tokens[index + 1]).isdigit():
        return f"{int(_port(tokens[index + 1])) + 1}-65535", index + 2
    if op == "lt" and index + 1 < len(tokens) and _port(tokens[index + 1]).isdigit():
        return f"0-{int(_port(tokens[index + 1])) - 1}", index + 2
    if op == "neq" and index + 1 < len(tokens):
        return f"!{_port(tokens[index + 1])}", index + 2
    return None, index


@dataclass
class AclEntry:
    acl: str
    sequence: int
    line_number: int
    text: str
    action: str
    sources: list[str]
    destinations: list[str]
    services: list[str]
    source_ports: list[str]
    logging: bool
    #: ``10 remark "..."`` (ArubaOS-Switch) / ``10 comment ...`` (AOS-CX).
    description: str | None = None


def parse_ace(
    acl: str, sequence: int, number: int, text: str, body: str, standard: bool, wildcard: bool
) -> AclEntry | None:
    """``permit tcp 10.0.0.0 0.0.0.255 any eq 22 log`` (after the sequence number)."""
    tokens = body.split()
    if not tokens or tokens[0].lower() not in {"permit", "deny"}:
        return None
    action = "allow" if tokens[0].lower() == "permit" else "deny"
    index = 1
    protocol = "ip"
    if not standard:
        if index < len(tokens) and (tokens[index].lower() in _PROTOCOLS or tokens[index].isdigit()):
            protocol = tokens[index].lower()
            index += 1
    if index >= len(tokens):
        return None
    source, index = _address(tokens, index, wildcard)
    source_port = None
    destination = "any"
    destination_port = None
    if not standard:
        source_port, index = _ports(tokens, index)
        if index < len(tokens) and tokens[index].lower() not in {"log", "count", "established"}:
            destination, index = _address(tokens, index, wildcard)
            destination_port, index = _ports(tokens, index)
    logging = any(token.lower() in {"log", "log-input"} for token in tokens[index:])
    if protocol in {"ip", "any"}:
        services = ["any"]
    elif destination_port:
        services = [f"{protocol}/{destination_port}"]
    else:
        services = [protocol]
    return AclEntry(
        acl=acl,
        sequence=sequence,
        line_number=number,
        text=text,
        action=action,
        sources=[source],
        destinations=[destination],
        services=services,
        source_ports=[f"{protocol}/{source_port}"] if source_port else [],
        logging=logging,
    )


def to_policy(entry: AclEntry, binding: tuple[str, str] | None) -> SecurityPolicy:
    return SecurityPolicy(
        id=f"{entry.acl}:{entry.sequence}",
        name=f"{entry.acl} {entry.sequence}",
        sources=entry.sources,
        destinations=entry.destinations,
        services=entry.services,
        source_ports=entry.source_ports,
        action=entry.action,
        logging_enabled=entry.logging,
        raw=entry.text,
        rulebase_name=entry.acl,
        sequence=entry.sequence,
        enforced=binding is not None,
        attached_interface=binding[0] if binding else None,
        direction=binding[1] if binding else None,
        description=entry.description,
    )


def subnet_sources(sources: list[str]) -> list[str]:
    subnets = []
    for source in sources:
        try:
            network = ipaddress.ip_network(source, strict=False)
        except ValueError:
            continue
        if network.prefixlen < network.max_prefixlen:
            subnets.append(str(network))
    return sorted(set(subnets))


def connected_interface(gateway: str | None, interfaces) -> str | None:
    """The interface whose subnet holds ``gateway``."""
    if not gateway:
        return None
    try:
        address = ipaddress.ip_address(gateway)
    except ValueError:
        return None
    for interface in interfaces:
        for prefix in interface.network_prefixes:
            try:
                if address in ipaddress.ip_network(prefix, strict=False):
                    return interface.name
            except ValueError:
                continue
    return None


def prefix_of(address: str) -> list[str]:
    try:
        return [str(ipaddress.ip_interface(address).network)]
    except ValueError:
        return []
