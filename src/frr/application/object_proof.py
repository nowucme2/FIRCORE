"""Prove a port through the objects a rule names, down to the line that opens it.

A rule usually names a service *group*, not a port: ``set service
"MV-SIPN-Swift"``. Quoting that line proved the rule uses the group but not
that the group opens tcp/80 -- on one FortiGate 854 of 1,046 port findings
quoted a line that did not show their port, and a client cannot be expected
to take "tcp/80" on trust. The object expansion already records the path
(``MV-SIPN-Swift`` -> ``Swift-Live&Test_49171-80`` -> ``tcp/80``); this module
finds each object's definition in the export and quotes, per step, the line
that carries it on: the group's member line, then the object's port line.

Object blocks are read in the three forms the corpus uses: FortiOS ``config
firewall service ...`` / ``edit``, Cisco ``object`` / ``object-group``, and
PAN-OS ``<service>`` / ``<service-group>`` entries. Another vendor yields no
chain, and the finding keeps the rule-line proof it had.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from frr.infrastructure.parsers.generic import HeuristicParser

#: FortiOS tables holding service / address objects.
_FORTIOS_TABLES = {
    "firewall service custom": "service",
    "firewall service group": "service",
    "firewall address": "address",
    "firewall addrgrp": "address",
    "firewall address6": "address",
    "firewall addrgrp6": "address",
}
_CISCO_HEADER = re.compile(r"^(object|object-group)\s+(service|network|protocol)\s+(\S+)", re.IGNORECASE)
_XML_ENTRY = re.compile(r'^<entry\s+name="([^"]+)"')
_XML_CONTAINERS = {"service": "service", "service-group": "service", "address": "address", "address-group": "address"}
_XML_OPEN = re.compile(r"^<([A-Za-z][\w.-]*)(?:\s[^>]*)?>$")
_XML_CLOSE = re.compile(r"^</([A-Za-z][\w.-]*)>$")

#: Cisco writes well-known ports by name (`eq www`); a port line must be found either way.
_PORT_NAMES: dict[int, set[str]] = {}
for _name, _port in HeuristicParser._ASA_PORT_NAMES.items():
    _PORT_NAMES.setdefault(_port, set()).add(_name)


@dataclass(frozen=True)
class Step:
    line_number: int
    text: str
    note: str
    start: int
    end: int


class ObjectDefinitionIndex:
    """Where each service/address object is defined: ``(role, name) -> [(start, end, scope)]``."""

    def __init__(self, config_text: str) -> None:
        self.lines = config_text.splitlines()
        self._spans: dict[tuple[str, str], list[tuple[int, int, str | None]]] = {}
        if "<config" in config_text[:4096] or config_text.lstrip().startswith("<"):
            self._read_xml()
        else:
            self._read_fortios()
            self._read_cisco()

    def _add(self, role: str, name: str, start: int, end: int, scope: str | None) -> None:
        self._spans.setdefault((role, name.lower()), []).append((start, end, scope))

    def _read_fortios(self) -> None:
        stack: list[str] = []
        vdom: str | None = None
        current: tuple[str, str, int] | None = None
        for number, raw in enumerate(self.lines, start=1):
            line = raw.strip()
            lowered = line.lower()
            if lowered.startswith("config "):
                stack.append(lowered[7:].strip())
                continue
            if lowered == "end":
                if stack:
                    stack.pop()
                if not stack:
                    vdom = None
                continue
            if lowered.startswith("edit ") and stack:
                name = line[5:].strip().strip('"')
                if stack[-1] == "vdom":
                    vdom = name
                    continue
                role = _FORTIOS_TABLES.get(stack[-1])
                current = (role, name, number) if role else None
                continue
            if lowered == "next":
                if current:
                    self._add(current[0], current[1], current[2], number, vdom)
                current = None

    def _read_cisco(self) -> None:
        open_block: tuple[str, str, int] | None = None
        for number, raw in enumerate(self.lines, start=1):
            if raw[:1] in {" ", "\t"}:
                continue
            if open_block:
                self._add(open_block[0], open_block[1], open_block[2], number - 1, None)
                open_block = None
            match = _CISCO_HEADER.match(raw.strip())
            if match:
                role = "address" if match.group(2).lower() == "network" else "service"
                open_block = (role, match.group(3), number)
        if open_block:
            self._add(open_block[0], open_block[1], open_block[2], len(self.lines), None)

    def _read_xml(self) -> None:
        stack: list[tuple[str, int, str | None]] = []  # tag, line, entry name
        for number, raw in enumerate(self.lines, start=1):
            line = raw.strip()
            if not line.startswith("<") or line.endswith("/>"):
                continue
            entry = _XML_ENTRY.match(line)
            if entry and not line.endswith("</entry>"):
                stack.append(("entry", number, entry.group(1)))
                continue
            if entry:
                parent = stack[-1][0] if stack else ""
                if parent in _XML_CONTAINERS:
                    self._add(_XML_CONTAINERS[parent], entry.group(1), number, number, None)
                continue
            opened = _XML_OPEN.match(line)
            if opened and not re.search(r"</[^>]+>$", line):
                stack.append((opened.group(1).lower(), number, None))
                continue
            closed = _XML_CLOSE.match(line)
            if closed:
                wanted = closed.group(1).lower()
                if not any(frame[0] == wanted for frame in stack):
                    continue
                while stack:
                    tag, start, name = stack.pop()
                    if tag == "entry" and name is not None and stack and stack[-1][0] in _XML_CONTAINERS:
                        self._add(_XML_CONTAINERS[stack[-1][0]], name, start, number, None)
                    if tag == wanted:
                        break

    def span(self, role: str, name: str, scope: str | None) -> tuple[int, int] | None:
        found = self._spans.get((role, name.lower().strip('"')), [])
        if not found:
            return None
        scoped = [item for item in found if item[2] and scope and item[2].lower() == scope.lower()]
        if scoped:
            return scoped[0][:2]
        unscoped = [item for item in found if not item[2]]
        if unscoped:
            return unscoped[0][:2]
        return found[0][:2] if len({item[:2] for item in found}) == 1 else None

    def find_in(
        self, span: tuple[int, int], pattern: re.Pattern, prefer: str | None = None
    ) -> tuple[int, str] | None:
        """The first line in ``span`` matching ``pattern``; one naming ``prefer`` (a protocol) wins."""
        start, end = span
        # The header line names the object; a port in its *name* is not the port.
        numbers = range(start + 1, end + 1) if end > start else range(start, start + 1)
        hits = [(n, self.lines[n - 1].strip()) for n in numbers if pattern.search(self.lines[n - 1])]
        if not hits:
            return None
        if prefer:
            preferred = [hit for hit in hits if re.search(rf"(?<![a-z]){prefer}(?![a-z])", hit[1], re.IGNORECASE)]
            if preferred:
                return preferred[0]
        return hits[0]


def _member_pattern(name: str) -> re.Pattern:
    escaped = re.escape(name)
    return re.compile(rf'(^|[\s">])("{escaped}"|{escaped})($|[\s"<])', re.IGNORECASE)


def _port_pattern(value: str) -> re.Pattern | None:
    """A line stating the port of an expanded value such as ``tcp/80`` or ``tcp/1433-1434``."""
    match = re.search(r"(\d+)(?:-(\d+))?\s*$", value)
    if not match:
        return None
    low = int(match.group(1))
    # A range is written `9000-10999` (FortiOS, PAN-OS) or `range 9000 10999` (Cisco).
    tokens = [re.escape(match.group(0).strip()), rf"{low}\s+{match.group(2)}"] if match.group(2) else [str(low)]
    tokens += [re.escape(name) for name in sorted(_PORT_NAMES.get(low, ()))]
    return re.compile(rf"(?<![\w.-])({'|'.join(tokens)})(?![\w.])", re.IGNORECASE)


def build_chain(
    index: ObjectDefinitionIndex,
    provenance: list[str],
    value: str,
    scope: str | None,
    role: str = "service",
) -> list[Step]:
    """One step per object on the path from the rule's own reference to ``value``.

    Returns what could be located; an empty list when the first object is not
    defined in the export (a predefined service, or a literal port on the rule).
    """
    steps: list[Step] = []
    for position, name in enumerate(provenance):
        span = index.span(role, name, scope)
        if span is None:
            break
        if position + 1 < len(provenance):
            following = provenance[position + 1]
            found = index.find_in(span, _member_pattern(following))
            if not found:
                break
            steps.append(Step(found[0], found[1], f"group {name} includes {following}", *span))
            continue
        pattern = _port_pattern(value)
        protocol = value.split("/", 1)[0].lower() if "/" in value else None
        found = index.find_in(span, pattern, protocol if protocol in {"tcp", "udp", "sctp"} else None) if pattern else None
        if found:
            steps.append(Step(found[0], found[1], f"{name} opens {value}", *span))
    return steps


#: Services built into the firmware, so no line in the export defines them.
#: Only definitions that are fixed and documented by the vendor are listed; a
#: wrong port here would be presented as proof.
PREDEFINED: dict[str, dict[str, str]] = {
    "palo_alto_networks": {"service-http": "tcp/80, tcp/8080", "service-https": "tcp/443"},
    "juniper_srx": {
        "junos-http": "tcp/80", "junos-https": "tcp/443", "junos-ftp": "tcp/21", "junos-tftp": "udp/69",
        "junos-telnet": "tcp/23", "junos-ssh": "tcp/22", "junos-smtp": "tcp/25", "junos-pop3": "tcp/110",
        "junos-imap": "tcp/143", "junos-ldap": "tcp/389", "junos-ms-sql": "tcp/1433", "junos-ntp": "udp/123",
        "junos-syslog": "udp/514", "junos-dns-udp": "udp/53", "junos-dns-tcp": "tcp/53",
    },
    "sophos_firewall": {
        "http": "tcp/80", "https": "tcp/443", "ftp": "tcp/21", "telnet": "tcp/23", "ssh": "tcp/22",
        "smtp": "tcp/25", "rdp": "tcp/3389",
    },
}
_VENDOR_LABEL = {"palo_alto_networks": "PAN-OS", "juniper_srx": "Junos", "sophos_firewall": "Sophos Firewall"}


def predefined_note(vendor: str, value: str) -> str | None:
    """``"service-http is predefined in PAN-OS as tcp/80, tcp/8080 ..."`` or ``None``."""
    ports = PREDEFINED.get(vendor, {}).get(value.strip().lower())
    if not ports:
        return None
    return (
        f"{value} is predefined in {_VENDOR_LABEL.get(vendor, vendor)} as {ports}; "
        "it is built into the firmware, so no line in the export defines it"
    )
