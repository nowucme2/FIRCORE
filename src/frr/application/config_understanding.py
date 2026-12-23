"""Which parts of a configuration did the tool not understand?

A parser reads the statements its author knew about and passes over the rest
in silence. A statement it passes over is never assessed: if it weakens the
device, no finding says so, and nothing in the report says it was not looked
at. This module makes that visible.

How "understood" is decided -- measured, not guessed:

1. The configuration is split into *statement families*: lines that are the
   same kind of statement, whatever their values. ``crypto ikev2 policy 10``
   and ``crypto ikev2 policy 20`` are one family; ``interface ... / ip
   address`` is a family inside the ``interface`` family; FortiOS
   ``config system interface / set allowaccess`` is one; so is a Junos
   ``set security zones`` statement or an XML element path.
2. Each family is replaced by a statement no parser knows (line numbering and
   indentation kept, so nothing derived from them moves) and the configuration
   is parsed again. If what the tool
   knows about the device -- rules, objects, interfaces, settings -- is the
   same with and without the family, the parser did not read it: *not
   understood*. If anything changed, the family is *understood*.
3. A family measured once is remembered for the vendor (``LearnedVocabulary``),
   so the next scan does not measure it again; a parser change clears what was
   remembered for it.

The assessor then decides, per family, whether it matters: *not security
relevant* (shown collapsed from then on), or *needs a check* (kept on a
backlog of statements to teach the tool). Those decisions are kept and apply
to every later scan of the same vendor -- that is how the tool learns which
unknown statements matter, without a person re-reading the same noise.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from frr.core.config import settings
from frr.domain.findings import ConfigUnderstanding, UnderstandingFamily

#: Wall-clock budget for measuring families on one scan. A family not measured
#: in time is reported as "not measured yet" and is measured on a later scan.
MEASURE_BUDGET_SECONDS = 12.0
#: A configuration this large is parsed too slowly to measure many families;
#: only remembered results are used, and the rest wait for a smaller export.
MAX_MEASURE_LINES = 60_000
#: Lines listed per family (the count is always complete).
LINES_SHOWN = 40

#: Fields that change with any edit to the text and say nothing about what was
#: understood.
_VOLATILE_KEYS = ("line", "hash", "raw", "position", "excerpt")


# -- statement families ----------------------------------------------------------


@dataclass
class _Family:
    signature: str
    parent: str = ""
    lines: list[int] = field(default_factory=list)  # 1-based, statement lines only
    blank: list[int] = field(default_factory=list)  # lines blanked when measuring (block incl. children)
    samples: list[str] = field(default_factory=list)


_COMMENT = re.compile(r"^\s*(!|#(?!config-version)|;|//|:(?!\s*$)|/\*|\*)")
_STRUCTURE = re.compile(r"^\s*(exit|end|next|quit|return|\}|\]|exit-address-family|!+)\s*;?\s*$")
_PROMPT = re.compile(r"^[A-Za-z0-9_.()-]+[#>]\s*(\S.*)?$")
_KEYWORD = re.compile(r"^[a-z][a-z0-9-]*$")
_HEXISH = re.compile(r"^[0-9a-f-]{8,}$")


def _keywords(tokens: list[str], limit: int, names: frozenset[str] = frozenset()) -> list[str]:
    """The leading keywords of a statement, stopping at its first value.

    ``crypto ikev2 policy 10`` -> crypto ikev2 policy; ``access-list
    OUTSIDE_IN extended`` -> access-list; ``ip address 10.0.0.1`` -> ip address.
    """
    out: list[str] = []
    for token in tokens:
        if len(out) >= limit:
            break
        if not _KEYWORD.match(token) or _HEXISH.match(token) or len(token) > 28 or (out and token in names):
            break
        out.append(token)
    return out


def _syntax(text: str) -> str:
    head = text.lstrip()[:200]
    if head.startswith("<"):
        return "xml"
    lines = [line for line in text.splitlines()[:4000] if line.strip()]
    if not lines:
        return "cli"
    starts = [line.split()[0] for line in lines]
    count = lambda *words: sum(1 for word in starts if word in words)  # noqa: E731
    if count("config") and count("edit") and count("set") and count("next", "end"):
        return "fortios"
    if count("set", "delete", "deactivate") > 0.6 * len(lines):
        return "set"
    if sum(1 for line in lines if line.rstrip().endswith(("{", "}", ";"))) > 0.6 * len(lines):
        return "braces"
    return "cli"


def statement_families(text: str, names: frozenset[str] = frozenset()) -> tuple[list[_Family], str, int]:
    """Families of the configuration's statements, its syntax, and statement count.

    ``names`` are the device's own names (interfaces, zones, objects) taken
    from the parsed model: ``mtu inside 1500`` and ``mtu outside 1500`` are one
    family, ``mtu``, not two.
    """
    syntax = _syntax(text)
    if syntax == "xml":
        return _xml_families(text), syntax, 0
    lines = text.splitlines()
    families: dict[tuple[str, str], _Family] = {}
    statements = 0

    def add(signature: str, parent: str, number: int, raw: str, blank: list[int]) -> None:
        family = families.setdefault((parent, signature), _Family(signature=signature, parent=parent))
        family.lines.append(number)
        family.blank.extend(blank)
        if len(family.samples) < 3:
            family.samples.append(raw.strip()[:200])

    if syntax == "fortios":
        path: list[str] = []
        for number, raw in enumerate(lines, start=1):
            tokens = raw.split()
            if not tokens or _COMMENT.match(raw):
                continue
            word = tokens[0]
            if word == "config":
                path.append(" ".join(_keywords(tokens[1:], 4, names)) or tokens[1] if len(tokens) > 1 else "")
                continue
            if word == "end":
                if path:
                    path.pop()
                continue
            if word in ("edit", "next"):
                continue
            statements += 1
            block = "config " + " / ".join(path) if path else "(top level)"
            key = " ".join(_keywords(tokens, 2, names)) or word
            add(key, block, number, raw, [number])
        return list(families.values()), syntax, statements

    if syntax == "set":
        for number, raw in enumerate(lines, start=1):
            tokens = raw.split()
            if not tokens or _COMMENT.match(raw) or _PROMPT.match(raw) and not raw.startswith(("set ", "delete ")):
                continue
            statements += 1
            add(" ".join(_keywords(tokens, 4, names)) or tokens[0], "", number, raw, [number])
        return list(families.values()), syntax, statements

    if syntax == "braces":
        stack: list[str] = []
        for number, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or _COMMENT.match(raw):
                continue
            if stripped.startswith("}"):
                if stack:
                    stack.pop()
                continue
            tokens = stripped.rstrip("{;").split()
            # An instance ("xe-0/1/2 {", "192.0.2.1/32;") is named by its shape,
            # so every interface's statements are one family.
            key = " ".join(_keywords(tokens, 2, names)) or ("*" if stripped.endswith("{") else "<value>")
            if stripped.endswith("{"):
                stack.append(key)
                continue
            statements += 1
            add(key, " / ".join(stack[:3]) or "(top level)", number, raw, [number])
        return list(families.values()), syntax, statements

    # Indented CLI (Cisco, Arista, Aruba, Huawei, SonicWall, Check Point clish ...):
    # a top-level statement and the indented lines under it form one block.
    blocks: list[tuple[int, str, list[tuple[int, str]]]] = []
    for number, raw in enumerate(lines, start=1):
        if not raw.strip() or _COMMENT.match(raw) or _STRUCTURE.match(raw):
            continue
        if raw[:1] in " \t" and blocks:
            blocks[-1][2].append((number, raw))
            continue
        if _PROMPT.match(raw) and not _KEYWORD.match(raw.split()[0]):
            continue  # a console prompt captured with the export
        blocks.append((number, raw, []))
    for number, raw, children in blocks:
        tokens = raw.split()
        signature = " ".join(_keywords(tokens, 3, names)) or tokens[0]
        statements += 1 + len(children)
        block_lines = [number, *(child for child, _ in children)]
        add(signature, "", number, raw, block_lines)
        for child_number, child_raw in children:
            child_tokens = child_raw.split()
            child_sig = " ".join(_keywords(child_tokens, 3, names)) or child_tokens[0]
            add(child_sig, signature, child_number, child_raw, [child_number])
    return list(families.values()), syntax, statements


def _xml_families(text: str) -> list[_Family]:
    from lxml import etree

    try:
        root = etree.fromstring(text.encode("utf-8"), parser=etree.XMLParser(recover=True, huge_tree=True))
    except etree.XMLSyntaxError:
        return []
    if root is None:
        return []
    families: dict[str, _Family] = {}
    for element in root.iter():
        if not isinstance(element.tag, str) or len(element):
            continue  # containers are named by their leaves
        path = []
        node = element
        while node is not None and node is not root:
            path.append(re.sub(r"^\{.*\}", "", node.tag))
            node = node.getparent()
        if not path:
            continue
        path.reverse()
        # Keep the shape, not the instance: entry names live in attributes.
        signature = " / ".join(path[-4:])
        family = families.setdefault(signature, _Family(signature=signature))
        line = element.sourceline or 0
        family.lines.append(line)
        if len(family.samples) < 3:
            value = (element.text or "").strip()
            family.samples.append(f"<{path[-1]}>{value[:120]}</{path[-1]}>" if value else f"<{path[-1]}/>")
    return list(families.values())


# -- measuring -------------------------------------------------------------------


def _fingerprint(inventory) -> str:
    def strip(value):
        if isinstance(value, dict):
            return {
                key: strip(item)
                for key, item in value.items()
                if not any(part in key.lower() for part in _VOLATILE_KEYS)
            }
        if isinstance(value, list):
            return [strip(item) for item in value]
        return value

    data = strip(inventory.model_dump(mode="json"))
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


_NAME_KEYS = ("name", "zone", "interface", "nameif", "vrf", "vdom", "context", "group", "member")


def model_names(inventory) -> frozenset[str]:
    """Single-word names the device defines, as the parser read them."""
    found: set[str] = set()

    def walk(value, key=""):
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, child_key.lower())
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
        elif isinstance(value, str) and any(part in key for part in _NAME_KEYS):
            if value and " " not in value and len(value) <= 40:
                found.add(value)

    walk(inventory.model_dump(mode="json"))
    return frozenset(found)


def _text_markers() -> tuple[str, ...]:
    try:
        from frr.application.platform_defaults import PLATFORM_DEFAULTS
    except ImportError:  # pragma: no cover
        return ()
    return tuple(
        sorted({marker.lower() for entries in PLATFORM_DEFAULTS.values() for entry in entries for marker in entry.explicit_markers})
    )


def model_lines(inventory) -> set[int]:
    """Configuration lines the parsed model says it read something from."""
    found: set[int] = set()

    def walk(value, key=""):
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, child_key.lower())
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
        elif isinstance(value, int) and not isinstance(value, bool) and "line" in key and value > 0:
            found.add(value)

    walk(inventory.model_dump(mode="json"))
    return found


_PARSER_WORDS: frozenset[str] | None = None


def _parser_words() -> frozenset[str]:
    """Every word the parsers' source code mentions: a statement keyword that
    appears nowhere in it is almost certainly not read."""
    global _PARSER_WORDS
    if _PARSER_WORDS is None:
        folder = Path(__file__).resolve().parents[1] / "infrastructure" / "parsers"
        words: set[str] = set()
        for path in folder.rglob("*.py"):
            words.update(re.findall(r"[a-z][a-z0-9-]{1,40}", path.read_text(encoding="utf-8", errors="ignore")))
        _PARSER_WORDS = frozenset(words)
    return _PARSER_WORDS


#: What a measured line is replaced with: a statement no parser knows, at the
#: line's own indentation. Blanking the line instead shifted anything counted
#: by non-blank lines (the ASA parser names rules that way: "Rule 14" became
#: "Rule 13") and could end an indented block early; an unknown statement is
#: passed over like the statement being measured, if that one is not read.
MASK = "zzfrr-measure"


def _masked(lines: list[str], numbers: list[int]) -> str:
    out = list(lines)
    for number in numbers:
        if 0 < number <= len(out):
            line = out[number - 1]
            indent = line[: len(line) - len(line.lstrip())]
            out[number - 1] = indent + MASK
    return "\n".join(out)


def _xml_without(text: str, signature: str) -> str:
    from lxml import etree

    root = etree.fromstring(text.encode("utf-8"), parser=etree.XMLParser(recover=True, huge_tree=True))
    wanted = signature.split(" / ")
    for element in list(root.iter()):
        if not isinstance(element.tag, str) or len(element):
            continue
        path = []
        node = element
        while node is not None and node is not root:
            path.append(re.sub(r"^\{.*\}", "", node.tag))
            node = node.getparent()
        path.reverse()
        if path[-len(wanted):] == wanted and element.getparent() is not None:
            element.text = None  # emptied, not removed: siblings keep their order
            for name in list(element.attrib):
                del element.attrib[name]
    return etree.tostring(root, encoding="unicode")


def _parser_version() -> str:
    """Changes whenever a parser changes, so remembered measurements are redone."""
    folder = Path(__file__).resolve().parents[1] / "infrastructure" / "parsers"
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*.py")):
        stat = path.stat()
        digest.update(f"{path.name}:{stat.st_size}:{int(stat.st_mtime)}".encode())
    return digest.hexdigest()[:16]


# -- what is remembered between scans -------------------------------------------


class LearnedVocabulary:
    """Per-vendor memory: measured families and the assessors' decisions.

    Stored under the server's storage folder, never in the repository: family
    signatures are statement keywords, but XML paths and lowercase names can
    carry a client's naming.
    """

    _lock = threading.Lock()

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or Path(settings.storage_root).parent / "learning"
        self.root.mkdir(parents=True, exist_ok=True)
        self.measured_path = self.root / "statement_measurements.json"
        self.decisions_path = self.root / "statement_decisions.json"

    # measurements
    def measured(self, vendor: str, version: str) -> dict[str, bool]:
        data = self._read(self.measured_path)
        entry = data.get(vendor) or {}
        if entry.get("parser_version") != version:
            return {}
        return entry.get("families", {})

    def remember(self, vendor: str, version: str, results: dict[str, bool]) -> None:
        if not results:
            return
        with self._lock:
            data = self._read(self.measured_path)
            entry = data.get(vendor) or {}
            if entry.get("parser_version") != version:
                entry = {"parser_version": version, "families": {}}
            entry["families"].update(results)
            data[vendor] = entry
            self._write(self.measured_path, data)

    # decisions
    def decisions(self, vendor: str) -> dict[str, dict]:
        return self._read(self.decisions_path).get(vendor, {})

    def all_decisions(self) -> dict[str, dict]:
        return self._read(self.decisions_path)

    def decide(self, vendor: str, key: str, decision: str, note: str, user: str, sample: str = "") -> dict:
        if decision not in {"not_relevant", "needs_check", "clear"}:
            raise ValueError("decision must be not_relevant, needs_check or clear")
        with self._lock:
            data = self._read(self.decisions_path)
            vendor_entry = data.setdefault(vendor, {})
            if decision == "clear":
                vendor_entry.pop(key, None)
                record = {}
            else:
                record = {
                    "decision": decision,
                    "note": note.strip()[:1000],
                    "sample": sample.strip()[:300],
                    "by": user,
                    "at": datetime.now(UTC).isoformat(timespec="seconds"),
                }
                vendor_entry[key] = record
            self._write(self.decisions_path, data)
        return record

    @staticmethod
    def _read(path: Path) -> dict:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    @staticmethod
    def _write(path: Path, data: dict) -> None:
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        temp.replace(path)


def family_key(parent: str, signature: str) -> str:
    return f"{parent} › {signature}" if parent else signature


# -- the analysis ----------------------------------------------------------------


class ConfigUnderstandingAnalyzer:
    def __init__(self, parse, vocabulary: LearnedVocabulary | None = None) -> None:
        """``parse`` turns configuration text into the parsed inventory."""
        self.parse = parse
        self.vocabulary = vocabulary

    def analyze(self, text: str, vendor: str, budget: float = MEASURE_BUDGET_SECONDS) -> ConfigUnderstanding:
        try:
            baseline_inventory = self.parse(text)
        except Exception:
            return ConfigUnderstanding(measured=False, note="The configuration could not be parsed.")
        families, syntax, statements = statement_families(text, model_names(baseline_inventory))
        if not families:
            return ConfigUnderstanding(
                measured=False, syntax=syntax, note="The configuration could not be split into statements."
            )
        version = _parser_version()
        vocabulary = self.vocabulary
        try:
            remembered = vocabulary.measured(vendor, version) if vocabulary else {}
            decisions = vocabulary.decisions(vendor) if vocabulary else {}
        except OSError:
            remembered, decisions = {}, {}
        lines = text.splitlines()
        baseline = _fingerprint(baseline_inventory)
        results: dict[str, bool] = {}
        new_results: dict[str, bool] = {}
        started = time.monotonic()
        can_measure = len(lines) <= MAX_MEASURE_LINES
        by_key = {family_key(family.parent, family.signature): family for family in families}
        # A line the model records it was read from is understood for certain;
        # its family needs no measuring.
        referenced = model_lines(baseline_inventory) if syntax != "xml" else set()
        # Statements read straight from the text rather than through the parser:
        # whether a platform default is overridden ("cdp enable").
        markers = _text_markers()
        if markers and syntax != "xml":
            for number, raw in enumerate(lines, start=1):
                if raw.strip().lower().startswith(markers):
                    referenced.add(number)
        pending = []
        for key, family in by_key.items():
            if key in remembered:
                results[key] = remembered[key]
            elif referenced.intersection(family.lines):
                results[key] = True
            else:
                pending.append(key)

        def unchanged_without(keys: list[str]) -> bool:
            if syntax == "xml":
                variant = text
                for key in keys:
                    variant = _xml_without(variant, by_key[key].signature)
            else:
                blank = [number for key in keys for number in by_key[key].blank]
                variant = _masked(lines, blank)
            try:
                return _fingerprint(self.parse(variant)) == baseline
            except Exception:  # the parser fails without them: it depends on them
                return False

        def out_of_time() -> bool:
            return not can_measure or time.monotonic() - started > budget

        # Group testing: one parse with a whole group blanked shows all of it
        # unread at once; a group that changes the model is split in half
        # until each family is settled. Families are grouped by block and
        # first keyword (``timeout conn``, ``timeout xlate`` ...), which a
        # parser tends to read all together or not at all; keywords the
        # parsers' code never mentions are grouped together. Biggest groups
        # first: they hide the most configuration.
        words = _parser_words()
        buckets: dict[tuple[str, str], list[str]] = {}
        for key in pending:
            family = by_key[key]
            parts = family.signature.split()
            head = parts[1] if parts[0] == "no" and len(parts) > 1 else parts[0]
            bucket = "?unread" if head not in words else head
            buckets.setdefault((family.parent, bucket), []).append(key)
        groups: list[list[str]] = []
        for members in sorted(buckets.values(), key=lambda keys: -sum(len(by_key[key].lines) for key in keys)):
            groups.extend(members[index : index + 12] for index in range(0, len(members), 12))
        while groups and not out_of_time():
            group = groups.pop(0)
            if unchanged_without(group):
                for key in group:
                    results[key] = new_results[key] = False
            elif len(group) == 1:
                results[group[0]] = new_results[group[0]] = True
            else:
                half = len(group) // 2
                groups[:0] = [group[:half], group[half:]]
        unmeasured = sum(1 for key in pending if key not in results)
        if vocabulary and new_results:
            try:
                vocabulary.remember(vendor, version, new_results)
            except OSError:
                pass

        out: list[UnderstandingFamily] = []
        for family in families:
            key = family_key(family.parent, family.signature)
            if key not in results:
                status = "not_measured"
            else:
                status = "understood" if results[key] else "not_understood"
            # A block that is understood says nothing about its sub-lines, but
            # a block that is not understood hides all of them: list them
            # under it rather than again on their own.
            decision = decisions.get(key, {})
            out.append(
                UnderstandingFamily(
                    key=key,
                    signature=family.signature,
                    block=family.parent,
                    status=status,
                    line_count=len(family.lines),
                    lines=family.lines[:LINES_SHOWN],
                    samples=family.samples,
                    decision=decision.get("decision", ""),
                    decision_note=decision.get("note", ""),
                    decided_by=decision.get("by", ""),
                    decided_at=decision.get("at", ""),
                )
            )
        hidden_parents = {item.signature for item in out if item.status == "not_understood" and not item.block}
        out = [item for item in out if not (item.block and item.block in hidden_parents and syntax == "cli")]
        not_understood = [item for item in out if item.status == "not_understood"]
        out.sort(key=lambda item: ({"not_understood": 0, "not_measured": 1, "understood": 2}[item.status], -item.line_count, item.key))
        lines_not_understood = sum(
            item.line_count for item in not_understood
        ) + sum(  # children of hidden blocks
            len(family.lines)
            for family in families
            if family.parent in hidden_parents and syntax == "cli"
        )
        understood_lines = sum(item.line_count for item in out if item.status == "understood")
        note = ""
        if unmeasured:
            note = (
                f"{unmeasured} statement families were not measured on this scan "
                + ("(the configuration is too large to measure each family)." if not can_measure else "(time limit); they are measured on the next scan of this vendor.")
            )
        return ConfigUnderstanding(
            measured=True,
            syntax=syntax,
            statement_lines=statements or sum(len(family.lines) for family in families),
            understood_lines=understood_lines,
            not_understood_lines=lines_not_understood,
            family_count=len(out),
            not_understood_count=len(not_understood),
            families=out,
            note=note,
        )
