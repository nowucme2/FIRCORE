"""Read a rule-usage export: how often the device matched each rule.

A configuration says what a rule allows; only the live device knows whether
anything uses it. The consultant collects one of these alongside the config:

======================  =====================================================
Cisco ASA / FTD         ``show access-list`` (``hitcnt=``), with ``show version``
                        for the uptime the counters cover
FortiGate               ``diagnose firewall iprope show 100004`` (hit count,
                        first and last use), with ``get system performance
                        status`` for the uptime
Palo Alto PAN-OS        ``show rule-hit-count vsys vsys-name <vsys> rule-base
                        security rules all``, or the same through the XML API
Juniper SRX             ``show security policies hit-count`` (text or ``| display
                        xml``), with ``show system uptime``
Check Point             ``mgmt_cli show access-rulebase ... show-hits true
                        --format json``
any of them             a CSV with a rule name or id column and a hit-count
                        column (FortiGate policy list, PAN-OS Policy
                        Optimizer, SmartConsole export)
======================  =====================================================

Every vendor format here was written from the vendor's documented output; none
has yet been checked against a real export, and the formats are recognised by
their own markers so an unexpected file is refused rather than misread.

A count is only evidence of "unused" together with the period it covers, so the
parser also reads what dates the export gives -- when it was taken, when the
device booted, when a counter was reset -- and leaves the window unknown rather
than guessing.
"""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta


class UsageFileError(ValueError):
    """The file is not a rule-usage export this tool can read."""


@dataclass
class UsageRow:
    hits: int
    #: The fields a rule can be found by; any may be empty.
    name: str | None = None
    number: int | None = None
    uid: str | None = None
    rulebase: str | None = None
    context: str | None = None
    #: ASA: the entry's own text, normalised, to tie it to the config line.
    text: str | None = None
    last_hit: datetime | None = None
    first_hit: datetime | None = None
    #: When this rule's counter started (PAN-OS last reset / rule creation).
    counter_since: datetime | None = None
    counter_since_basis: str | None = None
    raw: str = ""


@dataclass
class UsageExport:
    #: Vendor family the format belongs to (matches ``FirewallVendor`` values),
    #: or ``None`` for a CSV that names no vendor.
    vendor_family: tuple[str, ...] | None
    format_name: str
    rows: list[UsageRow] = field(default_factory=list)
    captured_at: datetime | None = None
    captured_basis: str | None = None
    #: Device boot time, where the export states the uptime.
    booted_at: datetime | None = None
    boot_basis: str | None = None
    notes: list[str] = field(default_factory=list)


ASA_FAMILY = ("cisco_asa", "cisco_firepower")
FORTI_FAMILY = ("fortinet_fortigate",)
PAN_FAMILY = ("palo_alto_networks",)
SRX_FAMILY = ("juniper_srx",)
CP_FAMILY = ("check_point",)


# ----- dates ----------------------------------------------------------------------

_MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}


def parse_date(text: str | None) -> datetime | None:
    """A timestamp in any of the forms the supported exports print.

    Returns ``None`` for an empty, ``-``, ``0`` or ambiguous value (a
    ``03/04/2026`` could be either month first or day first) rather than a
    guess: a wrong date turns into a wrong "unused for N days".
    """
    value = (text or "").strip().strip('"')
    if not value or value in {"-", "0", "never", "Never", "N/A", "n/a", "none"}:
        return None
    if re.fullmatch(r"\d{9,10}", value):  # epoch seconds (PAN-OS XML API)
        return datetime.fromtimestamp(int(value), UTC)
    if re.fullmatch(r"\d{12,13}", value):  # epoch milliseconds
        return datetime.fromtimestamp(int(value) / 1000, UTC)
    iso = re.match(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?", value)
    if iso:
        y, mo, d, h, mi, s = (int(part or 0) for part in iso.groups())
        try:
            return datetime(y, mo, d, h, mi, s, tzinfo=UTC)
        except ValueError:
            return None
    slash = re.match(r"(\d{4})/(\d{2})/(\d{2})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?", value)
    if slash:
        y, mo, d, h, mi, s = (int(part or 0) for part in slash.groups())
        try:
            return datetime(y, mo, d, h, mi, s, tzinfo=UTC)
        except ValueError:
            return None
    # "Mon Dec 14 10:02:01 2026" (PAN-OS CLI, FortiOS system time), "Dec 14 2026".
    words = re.match(
        r"(?:[A-Za-z]{3},?\s+)?([A-Za-z]{3})\s+(\d{1,2})(?:,)?\s+(?:(\d{1,2}):(\d{2})(?::(\d{2}))?\s+)?(?:[A-Z]{2,5}\s+)?(\d{4})",
        value,
    )
    if words and words.group(1).lower() in _MONTHS:
        month = _MONTHS[words.group(1).lower()]
        h, mi, s = (int(part or 0) for part in words.group(3, 4, 5))
        try:
            return datetime(int(words.group(6)), month, int(words.group(2)), h, mi, s, tzinfo=UTC)
        except ValueError:
            return None
    # "14 Dec 2026"
    dmy = re.match(r"(\d{1,2})[\s-]([A-Za-z]{3})[\s-](\d{4})", value)
    if dmy and dmy.group(2).lower() in _MONTHS:
        try:
            return datetime(int(dmy.group(3)), _MONTHS[dmy.group(2).lower()], int(dmy.group(1)), tzinfo=UTC)
        except ValueError:
            return None
    return None


def parse_count(text: str | None) -> int | None:
    """``48213``, ``48,213``, ``1.2K``, ``3M`` -> an integer; else ``None``."""
    value = (text or "").strip().replace(",", "").replace(" ", "")
    if not value:
        return None
    if re.fullmatch(r"\d+", value):
        return int(value)
    scaled = re.fullmatch(r"(\d+(?:\.\d+)?)([KkMmGg])", value)
    if scaled:
        factor = {"k": 1_000, "m": 1_000_000, "g": 1_000_000_000}[scaled.group(2).lower()]
        return int(float(scaled.group(1)) * factor)
    return None


def _uptime(text: str) -> timedelta | None:
    """``up 1 year 23 days 4 hours`` / ``Uptime: 143 days, 6 hours, 12 minutes``
    / ``uptime: 143 days, 6:12:33`` -> a duration."""
    years = re.search(r"(\d+)\s+years?", text)
    days = re.search(r"(\d+)\s+days?", text)
    hours = re.search(r"(\d+)\s+hours?", text)
    clock = re.search(r"days?,?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?", text)
    if not (years or days or hours or clock):
        return None
    total = timedelta(
        days=(int(years.group(1)) * 365 if years else 0) + (int(days.group(1)) if days else 0),
        hours=int(hours.group(1)) if hours else 0,
    )
    if clock and not hours:
        total += timedelta(hours=int(clock.group(1)), minutes=int(clock.group(2)))
    return total


# ----- Cisco ASA / FTD ------------------------------------------------------------

_ASA_ENTRY = re.compile(
    r"^(?P<indent>\s*)access-list\s+(?P<acl>\S+)\s+line\s+(?P<line>\d+)\s+(?P<body>.*?)\s*\(hitcnt=(?P<hits>\d+)\)(?P<tail>.*)$"
)
_ASA_CONTEXT = re.compile(r"changeto\s+context\s+(\S+)", re.IGNORECASE)
_ASA_PROMPT_CONTEXT = re.compile(r"^[\w.-]+/([\w.-]+)(?:/\w+)?\s*[#>]")


def normalise_asa_entry(text: str) -> str:
    """An ACE reduced to what identifies it, as config and ``show`` both print it.

    ``show access-list`` adds ``line N``, the hit counter, the entry hash and
    the logging defaults (``log informational interval 300``); the config
    writes ``log`` alone. Logging options and anything after them are dropped
    from both, as are ``(inactive)`` markers and FTD's ``rule-id`` tag.
    """
    value = re.sub(r"^\s*access-list\s+\S+\s+(?:line\s+\d+\s+)?", "", text.strip(), flags=re.IGNORECASE)
    value = re.sub(r"\(hitcnt=\d+\)", " ", value)
    value = re.sub(r"\b0x[0-9a-f]+\b", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"\(inactive\)|\binactive\b", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"\brule-id\s+\d+(?:\s+event-log\s+\S+)?", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"\s(?:log|time-range)\b.*$", " ", value, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", value).strip().lower()


def _parse_asa(text: str) -> UsageExport:
    export = UsageExport(vendor_family=ASA_FAMILY, format_name="Cisco ASA/FTD show access-list")
    context: str | None = None
    parent: UsageRow | None = None
    child_hits = 0
    rows: list[UsageRow] = []

    def close_parent() -> None:
        if parent is not None and child_hits > parent.hits:
            # Older images print 0 on an object-group parent and count on the
            # expanded children; newer ones print the sum on the parent.
            parent.hits = child_hits

    for line in text.splitlines():
        switched = _ASA_CONTEXT.search(line)
        if switched:
            context = switched.group(1)
            continue
        prompt = _ASA_PROMPT_CONTEXT.match(line)
        if prompt and "access-list" in line.lower():
            context = prompt.group(1)
        match = _ASA_ENTRY.match(line)
        if not match:
            continue
        body = match.group("body")
        if re.match(r"remark\b", body, re.IGNORECASE):
            continue
        hits = int(match.group("hits"))
        if match.group("indent"):
            # An expanded child of the parent entry above it.
            child_hits += hits
            continue
        close_parent()
        uid = re.search(r"\brule-id\s+(\d+)", line)
        parent = UsageRow(
            hits=hits,
            number=int(match.group("line")),
            uid=f"{match.group('acl')}:rule-id {uid.group(1)}" if uid else None,
            rulebase=match.group("acl"),
            context=context,
            text=normalise_asa_entry(f"{body}"),
            raw=line.strip(),
        )
        child_hits = 0
        rows.append(parent)
    close_parent()
    export.rows = rows
    up = re.search(r"^\S+\s+up\s+(.+)$", text, re.MULTILINE)
    clock = re.search(
        r"^\*?(\d{1,2}:\d{2}:\d{2})(?:\.\d+)?\s+\S+\s+[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d{4})\s*$",
        text,
        re.MULTILINE,
    )
    if clock:
        time_of_day, month, day, year = clock.groups()
        export.captured_at = parse_date(f"{month} {day} {time_of_day} {year}")
        export.captured_basis = "show clock"
    if up and (duration := _uptime(up.group(1))):
        reference = export.captured_at or datetime.now(UTC)
        export.booted_at = reference - duration
        export.boot_basis = f"device uptime ({up.group(0).strip()})"
    return export


# ----- FortiGate ------------------------------------------------------------------

_FORTI_ENTRY = re.compile(r"^\s*(?:policy\s+)?(?:idx|index)=(\d+)\b.*?hit count:\s*(\d+)", re.IGNORECASE)
_FORTI_INDEX_ONLY = re.compile(r"^\s*(?:policy\s+)?(?:idx|index)=(\d+)\b", re.IGNORECASE)
_FORTI_HIT = re.compile(r"hit count:\s*(\d+)", re.IGNORECASE)
_FORTI_FIRST_LAST = re.compile(
    r"^\s*first:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+last:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})",
    re.IGNORECASE,
)
_FORTI_VDOM = re.compile(r"^\s*(?:\S+\s+)?\((\S+)\)\s*#|^\s*edit\s+(\S+)\s*$", re.IGNORECASE)


def _parse_fortigate(text: str) -> UsageExport:
    export = UsageExport(vendor_family=FORTI_FAMILY, format_name="FortiGate diagnose firewall iprope show")
    vdom: str | None = None
    current: UsageRow | None = None
    for line in text.splitlines():
        prompt = _FORTI_VDOM.match(line)
        if prompt:
            # `FGT (root) # ...` or `edit root` under `config vdom`. `(vdom)`
            # is the prompt while choosing one, and `(global)` is no VDOM.
            name = (prompt.group(1) or prompt.group(2) or "").strip('"')
            if name.lower() == "global":
                vdom = None
            elif name and name.lower() != "vdom":
                vdom = name
            continue
        index = _FORTI_INDEX_ONLY.match(line)
        hit = _FORTI_HIT.search(line)
        if index and hit:
            current = UsageRow(hits=int(hit.group(1)), number=int(index.group(1)), context=vdom, raw=line.strip())
            export.rows.append(current)
            continue
        if index:
            # ``iprope list`` prints the index on one line and the counters later.
            current = UsageRow(hits=-1, number=int(index.group(1)), context=vdom, raw=line.strip())
            export.rows.append(current)
            continue
        if current is not None and hit and current.hits < 0:
            current.hits = int(hit.group(1))
            current.raw = f"{current.raw} … {hit.group(0)}"
            continue
        dates = _FORTI_FIRST_LAST.match(line)
        if current is not None and dates:
            current.first_hit = parse_date(dates.group(1))
            current.last_hit = parse_date(dates.group(2))
            current.raw = f"{current.raw}\n{line.strip()}"
    export.rows = [row for row in export.rows if row.hits >= 0]
    system_time = re.search(r"^\s*System time:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    if system_time:
        export.captured_at = parse_date(system_time.group(1))
        export.captured_basis = "get system status (System time)"
    up = re.search(r"^\s*Uptime:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    if up and (duration := _uptime(up.group(1))):
        export.booted_at = (export.captured_at or datetime.now(UTC)) - duration
        export.boot_basis = f"device uptime ({up.group(0).strip()})"
    return export


# ----- Palo Alto ------------------------------------------------------------------


def _parse_panos_xml(root: ET.Element) -> UsageExport:
    export = UsageExport(vendor_family=PAN_FAMILY, format_name="PAN-OS rule-hit-count (XML)")
    for scope_name in ("vsys", "device-group"):
        for scope in root.iter(scope_name):
            for holder in scope.findall("entry"):
                context = holder.get("name")
                for rulebase in holder.iter("rule-base"):
                    for base in rulebase.findall("entry"):
                        base_name = base.get("name") or ""
                        if "security" not in base_name:
                            continue
                        for rule in base.iter("entry"):
                            if rule.find("hit-count") is None:
                                continue
                            export.rows.append(_panos_row(rule, context, base_name))
    return export


def _panos_row(rule: ET.Element, context: str | None, base_name: str) -> UsageRow:
    def text_of(tag: str) -> str | None:
        node = rule.find(tag)
        return node.text if node is not None else None

    reset = parse_date(text_of("last-reset-timestamp"))
    created = parse_date(text_of("rule-creation-timestamp"))
    since, basis = _panos_since(reset, created)
    hits = parse_count(text_of("hit-count")) or 0
    return UsageRow(
        hits=hits,
        name=rule.get("name"),
        rulebase=base_name,
        context=context,
        last_hit=parse_date(text_of("last-hit-timestamp")),
        first_hit=parse_date(text_of("first-hit-timestamp")),
        counter_since=since,
        counter_since_basis=basis,
        raw=f'{rule.get("name")}: hit-count {hits}, last hit {_day(parse_date(text_of("last-hit-timestamp")))}, '
        f'counter since {_day(since)}',
    )


def _day(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d") if value else "-"


def _panos_since(reset: datetime | None, created: datetime | None) -> tuple[datetime | None, str | None]:
    """A PAN-OS counter runs from the later of the rule's creation and its last reset."""
    if reset and (not created or reset >= created):
        return reset, "the counter's last reset (PAN-OS)"
    if created:
        return created, "the rule's creation (PAN-OS)"
    return None, None


_PAN_STAMP = r"(?:[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}|-)"


def _parse_panos_text(text: str) -> UsageExport:
    export = UsageExport(vendor_family=PAN_FAMILY, format_name="PAN-OS show rule-hit-count")
    header = re.search(r"^.*Rule Name\s+Hit Count.*$", text, re.MULTILINE | re.IGNORECASE)
    columns = []
    if header:
        for label in ("last hit", "last reset", "first hit", "rule creation", "rule modification"):
            position = header.group(0).lower().find(label)
            if position >= 0:
                columns.append((position, label))
        columns = [label for _, label in sorted(columns)]
    context = None
    command = re.search(r"vsys-name\s+(\S+)", text)
    if command:
        context = command.group(1)
    row_pattern = re.compile(rf"^\s*(?P<name>\S.*?)\s{{2,}}(?P<hits>\d+)\s+(?P<rest>(?:{_PAN_STAMP}\s*)*)\s*$")
    for line in text.splitlines():
        switched = re.search(r"vsys-name\s+(\S+)", line)
        if switched:
            context = switched.group(1)
            continue
        match = row_pattern.match(line)
        if not match or match.group("name").lower().startswith("rule name"):
            continue
        stamps = re.findall(_PAN_STAMP, match.group("rest"))
        by_label = dict(zip(columns, stamps, strict=False))
        reset = parse_date(by_label.get("last reset"))
        created = parse_date(by_label.get("rule creation"))
        since, basis = _panos_since(reset, created)
        export.rows.append(
            UsageRow(
                hits=int(match.group("hits")),
                name=match.group("name").strip(),
                rulebase="security",
                context=context,
                last_hit=parse_date(by_label.get("last hit")),
                first_hit=parse_date(by_label.get("first hit")),
                counter_since=since,
                counter_since_basis=basis,
                raw=line.strip(),
            )
        )
    return export


# ----- Juniper SRX ----------------------------------------------------------------


def _parse_srx(text: str) -> UsageExport:
    export = UsageExport(vendor_family=SRX_FAMILY, format_name="Junos show security policies hit-count")
    logical = None
    if "<policy-hit-count-entry" in text:
        export.format_name += " (XML)"
        for entry in re.findall(r"<policy-hit-count-entry>(.*?)</policy-hit-count-entry>", text, re.DOTALL):
            def tag(name: str, body: str = entry) -> str | None:
                found = re.search(rf"<{name}>\s*(.*?)\s*</{name}>", body, re.DOTALL)
                return found.group(1) if found else None

            from_zone, to_zone = tag("policy-hit-count-from-zone"), tag("policy-hit-count-to-zone")
            export.rows.append(
                UsageRow(
                    hits=parse_count(tag("policy-hit-count-count")) or 0,
                    name=tag("policy-hit-count-policy-name"),
                    rulebase=f"{from_zone}->{to_zone}" if from_zone and to_zone else None,
                    raw=re.sub(r"\s+", " ", entry).strip(),
                )
            )
    else:
        row = re.compile(r"^\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$")
        for line in text.splitlines():
            system = re.match(r"^\s*Logical system:\s*(\S+)", line)
            if system:
                logical = None if system.group(1) == "root-logical-system" else system.group(1)
                continue
            match = row.match(line)
            if match:
                _, from_zone, to_zone, name, count = match.groups()
                export.rows.append(
                    UsageRow(
                        hits=int(count),
                        number=int(match.group(1)),
                        name=name,
                        rulebase=f"{from_zone}->{to_zone}",
                        context=logical,
                        raw=line.strip(),
                    )
                )
    current = re.search(r"^\s*Current time:\s*(.+)$", text, re.MULTILINE)
    booted = re.search(r"^\s*System booted:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", text, re.MULTILINE)
    if current:
        export.captured_at = parse_date(current.group(1))
        export.captured_basis = "show system uptime (Current time)"
    if booted:
        export.booted_at = parse_date(booted.group(1))
        export.boot_basis = f"device boot time ({booted.group(0).strip()})"
    return export


# ----- Check Point ----------------------------------------------------------------


def _parse_checkpoint(data) -> UsageExport:
    export = UsageExport(vendor_family=CP_FAMILY, format_name="Check Point show access-rulebase (show-hits)")
    settings = data.get("hits-settings") if isinstance(data, dict) else None
    layer = data.get("name") if isinstance(data, dict) else None

    def walk(node) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
            return
        if not isinstance(node, dict):
            return
        if node.get("type") == "access-rule" and isinstance(node.get("hits"), dict):
            hits = node["hits"]

            def date(key: str):
                value = hits.get(key)
                if isinstance(value, dict):
                    return parse_date(value.get("iso-8601") or str(value.get("posix") or ""))
                return parse_date(str(value) if value is not None else None)

            number = node.get("rule-number")
            export.rows.append(
                UsageRow(
                    hits=parse_count(str(hits.get("value", 0))) or 0,
                    name=node.get("name"),
                    number=int(number) if isinstance(number, int) or str(number).isdigit() else None,
                    uid=node.get("uid"),
                    # The layer ("Network") is not what the config parser
                    # calls the rulebase; it stays in the row for the reader.
                    first_hit=date("first-date"),
                    last_hit=date("last-date"),
                    raw=f'{layer or "layer"} rule {number} "{node.get("name") or ""}": hits {hits.get("value", 0)}',
                )
            )
        for value in node.values():
            if isinstance(value, (list, dict)):
                walk(value)

    walk(data)
    if isinstance(settings, dict):
        start = parse_date(str(settings.get("from-date") or ""))
        if start:
            export.booted_at = start
            export.boot_basis = f"the hit-count period requested (from-date {settings.get('from-date')})"
    return export


# ----- CSV ------------------------------------------------------------------------

_CSV_COLUMNS = {
    "name": ("rule name", "policy name", "name", "rule"),
    "number": ("policy id", "rule number", "rule id", "id", "no.", "no", "#", "seq", "sequence", "index", "line"),
    "hits": ("hit count", "hit_count", "hitcount", "hits", "policy count", "hitcnt", "count"),
    "last": ("last hit", "last used", "last hit timestamp", "last-hit", "last hit date", "last_hit", "last match"),
    "first": ("first hit", "first used", "first hit timestamp", "first-hit", "first_hit"),
    "reset": ("last reset", "last reset timestamp", "counter reset"),
    "created": ("rule creation", "rule creation timestamp", "created", "creation date"),
    "context": ("vsys", "vdom", "context", "virtual system", "device group", "logical system"),
    "rulebase": ("rulebase", "rule base", "acl", "access list", "access-list", "layer", "policy package"),
    "uid": ("uid", "uuid", "rule uid"),
}


def _csv_header_map(header: list[str]) -> dict[str, int]:
    lowered = [cell.strip().strip("﻿").lower() for cell in header]
    found: dict[str, int] = {}
    for key, names in _CSV_COLUMNS.items():
        for name in names:
            if name in lowered and lowered.index(name) not in found.values():
                found[key] = lowered.index(name)
                break
    return found


def _parse_csv(text: str) -> UsageExport:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    header_index = next(
        (i for i, row in enumerate(rows[:20]) if (m := _csv_header_map(row)).get("hits") is not None and ("name" in m or "number" in m)),
        None,
    )
    if header_index is None:
        raise UsageFileError(
            "The CSV has no column for the hit count together with a rule name or id column."
        )
    columns = _csv_header_map(rows[header_index])
    export = UsageExport(vendor_family=None, format_name="CSV rule-usage export")

    def cell(row: list[str], key: str) -> str | None:
        index = columns.get(key)
        return row[index].strip() if index is not None and index < len(row) else None

    for row in rows[header_index + 1:]:
        if not any(part.strip() for part in row):
            continue
        hits = parse_count(cell(row, "hits"))
        if hits is None:
            continue
        number_text = cell(row, "number") or ""
        reset, created = parse_date(cell(row, "reset")), parse_date(cell(row, "created"))
        since, basis = _panos_since(reset, created) if (reset or created) else (None, None)
        export.rows.append(
            UsageRow(
                hits=hits,
                name=cell(row, "name") or None,
                number=int(number_text) if number_text.isdigit() else None,
                uid=cell(row, "uid") or None,
                rulebase=cell(row, "rulebase") or None,
                context=cell(row, "context") or None,
                last_hit=parse_date(cell(row, "last")),
                first_hit=parse_date(cell(row, "first")),
                counter_since=since,
                counter_since_basis=basis.replace(" (PAN-OS)", "") if basis else None,
                raw=", ".join(part.strip() for part in row),
            )
        )
    return export


# ----- entry point ----------------------------------------------------------------


def parse_usage_export(text: str, filename: str | None = None) -> UsageExport:
    """Recognise the export's format and read it.

    Raises :class:`UsageFileError` when the file is none of the supported
    formats or contains no usage rows; the review then runs without usage data
    and says why.
    """
    body = (text or "").lstrip("﻿")
    if not body.strip():
        raise UsageFileError("The rule-usage file is empty.")
    stripped = body.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as error:
            raise UsageFileError(f"The rule-usage file looks like JSON but does not parse ({error}).") from error
        export = _parse_checkpoint(data)
    elif "hitcnt=" in body:
        export = _parse_asa(body)
    elif re.search(r"hit count:\s*\d+", body, re.IGNORECASE) and re.search(r"\b(?:idx|index)=\d+", body):
        export = _parse_fortigate(body)
    elif "<rule-hit-count" in body:
        try:
            root = ET.fromstring(body[body.find("<"):])
        except ET.ParseError as error:
            raise UsageFileError(f"The PAN-OS rule-hit-count XML is not well formed ({error}).") from error
        export = _parse_panos_xml(root)
    elif re.search(r"Rule Name\s+Hit Count", body, re.IGNORECASE):
        export = _parse_panos_text(body)
    elif "<policy-hit-count" in body or re.search(r"From zone\s+To zone\s+Name\s+Policy count", body, re.IGNORECASE):
        export = _parse_srx(body)
    elif re.search(r"[,;\t]", body.splitlines()[0] if body.splitlines() else ""):
        export = _parse_csv(body)
    else:
        raise UsageFileError(
            "This file is not a rule-usage export FICORE recognises. Supply the device's hit-count "
            "output: ASA/FTD 'show access-list', FortiGate 'diagnose firewall iprope show 100004', "
            "PAN-OS 'show rule-hit-count', SRX 'show security policies hit-count', Check Point "
            "'show access-rulebase ... show-hits true' (JSON), or a CSV with a hit-count column."
        )
    if not export.rows:
        raise UsageFileError(f"The file was read as {export.format_name} but contains no rule hit counts.")
    if filename:
        export.notes.append(f"Read from {filename}.")
    return export
