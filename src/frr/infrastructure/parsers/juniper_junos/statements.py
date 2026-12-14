"""Junos configuration as a list of ``set`` statements, each with its source line.

Both export forms are read: ``show configuration | display set`` and the
hierarchical brace form ``show configuration`` prints.  The brace form is
flattened by the SRX parser's ``flatten_junos_braces``; to keep every finding
able to quote the line it came from, each leaf is tagged with its line number
before flattening and the tag is read back afterwards.

Three things Junos does to a configuration are applied here, because reading
around them produces findings about settings the device does not run:

* ``deactivate`` (``inactive:`` in the brace form) -- the statement stays in
  the export and is ignored by the device (``apply_junos_deactivation``);
* ``groups`` / ``apply-groups`` -- a group is a template and does nothing until
  applied; once applied its statements are part of the configuration, so a
  syslog host or SSH setting held in a group is live;
* ``interface-range`` -- one block of settings for many ports.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

from frr.infrastructure.parsers.juniper_srx.parser import (
    apply_junos_deactivation,
    flatten_junos_braces,
)

_TAG = re.compile(r"\s@@L(\d+)$")
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')


@dataclass
class Statement:
    """One ``set`` statement: its path tokens (``set`` dropped, quotes removed)."""

    line: int | None
    tokens: list[str]
    #: Line number of the statement this one was expanded from (group or range).
    origin: str | None = None

    @property
    def low(self) -> list[str]:
        return [token.lower() for token in self.tokens]

    def text(self) -> str:
        return "set " + " ".join(f'"{t}"' if (" " in t or not t) else t for t in self.tokens)

    def starts(self, *prefix: str) -> bool:
        low = self.low
        return len(low) >= len(prefix) and all(
            want is None or low[index] == want for index, want in enumerate(prefix)
        )


def is_set_form(config_text: str) -> bool:
    return bool(re.search(r"^\s*set\s", config_text, re.MULTILINE))


def _tag_brace_lines(config_text: str) -> str:
    tagged: list[str] = []
    for number, raw in enumerate(config_text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith(("#", "/*")):
            tagged.append(raw)
            continue
        tagged.append(re.sub(r";(\s*##.*)?\s*$", lambda m, number=number: f" @@L{number};{m.group(1) or ''}", raw, count=1))
    return "\n".join(tagged)


def _tokens(text: str) -> list[str]:
    out: list[str] = []
    for token in _TOKEN.findall(text):
        if token in {"[", "]"}:
            continue
        if token.startswith('"') and token.endswith('"') and len(token) >= 2:
            token = token[1:-1]
        out.append(token)
    return out


def raw_statements(config_text: str) -> list[Statement]:
    """Live ``set`` statements, deactivated ones removed, with line numbers."""
    if is_set_form(config_text):
        lines = []
        for number, raw in enumerate(config_text.splitlines(), start=1):
            stripped = raw.strip()
            if re.match(r"^set\s", stripped, re.IGNORECASE):
                lines.append(f"{stripped} @@L{number}")
            elif re.match(r"^(deactivate|activate)\s", stripped, re.IGNORECASE):
                lines.append(stripped)
        text = "\n".join(lines)
    else:
        text = flatten_junos_braces(_tag_brace_lines(config_text))
    text, _ = apply_junos_deactivation(text)
    statements: list[Statement] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.lower().startswith("set "):
            continue
        number = None
        tag = _TAG.search(line)
        if tag:
            number = int(tag.group(1))
            line = line[: tag.start()]
        else:
            # A brace leaf whose ``;`` carried the tag inside a bracket list.
            inner = re.search(r"\s@@L(\d+)(?=\s*\]?$)", line)
            if inner:
                number = int(inner.group(1))
                line = line[: inner.start()] + line[inner.end():]
        tokens = _tokens(line[4:])
        tokens = [token for token in tokens if not token.startswith("@@L")]
        if tokens:
            statements.append(Statement(number, tokens))
    return statements


# --------------------------------------------------------------------------- #
# apply-groups


def _glob(token: str) -> str | None:
    if token.startswith("<") and token.endswith(">"):
        return token[1:-1]
    return None


def _expand_groups(statements: list[Statement]) -> list[Statement]:
    groups: dict[str, list[Statement]] = {}
    applied: list[tuple[list[str], list[str]]] = []
    base: list[Statement] = []
    for statement in statements:
        low = statement.low
        if low[0] == "groups" and len(low) >= 3:
            groups.setdefault(statement.tokens[1], []).append(Statement(statement.line, statement.tokens[2:]))
            continue
        if "apply-groups" in low:
            index = low.index("apply-groups")
            applied.append((statement.tokens[:index], statement.tokens[index + 1:]))
            continue
        if "apply-groups-except" in low:
            continue
        base.append(statement)
    if not applied:
        return base

    def matches(pattern: str, value: str) -> bool:
        glob = _glob(pattern)
        return fnmatchcase(value, glob) if glob is not None else pattern.lower() == value.lower()

    def resolve(tokens: list[str]) -> list[list[str]]:
        """Replace each ``<glob>`` with the concrete names the configuration has there."""
        results = [[]]
        for position, token in enumerate(tokens):
            glob = _glob(token)
            if glob is None:
                results = [prefix + [token] for prefix in results]
                continue
            expanded: list[list[str]] = []
            for prefix in results:
                seen: list[str] = []
                for statement in base:
                    if len(statement.tokens) > position and [t.lower() for t in statement.tokens[:position]] == [
                        p.lower() for p in prefix
                    ] and fnmatchcase(statement.tokens[position], glob) and statement.tokens[position] not in seen:
                        seen.append(statement.tokens[position])
                expanded.extend(prefix + [name] for name in seen)
            results = expanded
            if not results:
                return []
        return results

    added: list[Statement] = []
    for path, names in applied:
        for name in names:
            for statement in groups.get(name, []):
                tokens = statement.tokens
                if path:
                    if len(tokens) <= len(path) or not all(matches(p, v) for p, v in zip(tokens, path, strict=False)):
                        continue
                    tokens = list(path) + tokens[len(path):]
                for concrete in resolve(tokens):
                    added.append(Statement(statement.line, concrete, origin=f"group {name}"))
    return base + added


# --------------------------------------------------------------------------- #
# interface-range


def _member_ports(spec: str) -> list[str]:
    """``ge-0/0/[0-23]`` / ``ge-0/0/5`` -> concrete port names."""
    match = re.match(r"^(.*?)\[(\d+)-(\d+)\]$", spec)
    if match:
        prefix, low, high = match.group(1), int(match.group(2)), int(match.group(3))
        return [f"{prefix}{n}" for n in range(low, min(high, low + 512) + 1)]
    return [spec]


def _port_range(start: str, end: str) -> list[str]:
    a = re.match(r"^(.*?)(\d+)$", start)
    b = re.match(r"^(.*?)(\d+)$", end)
    if not a or not b:
        return [start, end]
    if a.group(1) == b.group(1):
        return [f"{a.group(1)}{n}" for n in range(int(a.group(2)), int(b.group(2)) + 1)]
    # ge-0/0/40 to ge-0/1/3 crosses a PIC: list the two ends only.
    return [start, end]


def interface_ranges(statements: list[Statement]) -> dict[str, list[str]]:
    ranges: dict[str, list[str]] = {}
    for statement in statements:
        low = statement.low
        if not statement.starts("interfaces", "interface-range") or len(low) < 5:
            continue
        name = statement.tokens[2]
        if low[3] == "member":
            ranges.setdefault(name, []).extend(_member_ports(statement.tokens[4]))
        elif low[3] == "member-range" and len(low) >= 7 and low[5] == "to":
            ranges.setdefault(name, []).extend(_port_range(statement.tokens[4], statement.tokens[6]))
        else:
            ranges.setdefault(name, [])
    return ranges


def _expand_ranges(statements: list[Statement]) -> list[Statement]:
    ranges = interface_ranges(statements)
    if not ranges:
        return statements
    out: list[Statement] = []
    for statement in statements:
        if not statement.starts("interfaces", "interface-range"):
            out.append(statement)
            continue
        low = statement.low
        if len(low) < 4 or low[3] in {"member", "member-range"}:
            continue
        for port in dict.fromkeys(ranges.get(statement.tokens[2], [])):
            out.append(Statement(statement.line, ["interfaces", port, *statement.tokens[3:]],
                                 origin=f"interface-range {statement.tokens[2]}"))
    return out


def junos_statements(config_text: str) -> list[Statement]:
    return _expand_ranges(_expand_groups(raw_statements(config_text)))


# --------------------------------------------------------------------------- #
# Detection

#: Statements only an SRX (or another security platform) carries.
_SRX_ONLY = re.compile(
    r"^set\s+(?:security\s+(?:policies|zones|nat|screen|flow|idp|utm|alg|application-tracking)\b|"
    r"chassis\s+cluster\b)",
    re.IGNORECASE | re.MULTILINE,
)
#: A whole-device export: ``set version`` / ``version X;`` is the first line
#: Junos prints, in both forms.
_VERSION = re.compile(r"^\s*(?:set\s+)?version\s+\"?\d+\.\d+[A-Z]\S*", re.IGNORECASE | re.MULTILINE)
_SWITCH_MARKERS = (
    re.compile(r"^set\s+interfaces\s+\S+\s+unit\s+\d+\s+family\s+ethernet-switching\b", re.I | re.M),
    re.compile(r"^set\s+ethernet-switching-options\b", re.I | re.M),
    re.compile(r"\binterface-mode\s+(?:access|trunk)\b", re.I),
    re.compile(r"\bport-mode\s+(?:access|trunk)\b", re.I),
    re.compile(r"^set\s+vlans\s+\S+\s+vlan-id\s+\d+", re.I | re.M),
    re.compile(r"^set\s+protocols\s+(?:rstp|mstp|vstp)\b", re.I | re.M),
    re.compile(r"^set\s+virtual-chassis\b", re.I | re.M),
    re.compile(r"^set\s+switch-options\b", re.I | re.M),
    re.compile(r"^set\s+protocols\s+layer2-control\b", re.I | re.M),
)
_ROUTER_MARKERS = (
    re.compile(r"^set\s+chassis\s+(?:fpc|network-services|redundancy|aggregated-devices)\b", re.I | re.M),
    re.compile(r"^set\s+(?:routing-instances\s+\S+\s+)?protocols\s+(?:bgp|ospf3?|isis|mpls|ldp|rsvp|pim)\b", re.I | re.M),
    re.compile(r"^set\s+routing-options\b", re.I | re.M),
    re.compile(r"^set\s+interfaces\s+(?:irb|lo0|ae\d+|xe-|et-)\S*\s+unit\s", re.I | re.M),
    re.compile(r"^set\s+forwarding-options\b", re.I | re.M),
    re.compile(r"^set\s+firewall\s+(?:family\s+\S+\s+)?filter\b", re.I | re.M),
    re.compile(r"^set\s+system\s+root-authentication\b", re.I | re.M),
)


def junos_platform_evidence(config_text: str) -> tuple[int, int] | None:
    """(switch markers, router markers) for an EX/MX/QFX export, or ``None``.

    ``None`` when the text is not a whole Junos device export or carries any
    SRX security stanza -- those stay with the SRX parser.  A configuration
    fragment without the ``version`` statement is not claimed either: the
    Batfish Junos corpus of feature snippets is SRX-parser territory.
    """
    if not _VERSION.search(config_text):
        return None
    text = config_text if is_set_form(config_text) else flatten_junos_braces(config_text)
    if not re.search(r"^set\s+(?:system|interfaces)\s", text, re.IGNORECASE | re.MULTILINE):
        return None
    if _SRX_ONLY.search(text):
        return None
    switch = sum(1 for marker in _SWITCH_MARKERS if marker.search(text))
    router = sum(1 for marker in _ROUTER_MARKERS if marker.search(text))
    if not switch and router < 2:
        return None
    return switch, router


__all__ = ["Statement", "interface_ranges", "junos_platform_evidence", "junos_statements", "raw_statements"]
