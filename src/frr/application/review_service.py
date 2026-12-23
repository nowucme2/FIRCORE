import re
import xml.etree.ElementTree as ET
from bisect import bisect_right

from frr.application.ai_engine import AiExplanationEngine
from frr.application.analysis_coverage import AnalysisCoverageBuilder
from frr.application.benchmark_catalog import BenchmarkCatalog
from frr.application.compliance_engine import ComplianceEngine
from frr.application.coverage_matrix import CoverageMatrixBuilder
from frr.application.custom_checklist import CustomChecklistEngine
from frr.application.entities import context_word, device_kind
from frr.application.flow_assessment import FlowAssessmentBuilder
from frr.application.manual_validation import ManualValidationTaskBuilder
from frr.application.object_expansion import ObjectExpansionEngine
from frr.application.object_proof import ObjectDefinitionIndex, build_chain, predefined_note
from frr.application.observation import ObservationBuilder
from frr.application.policy_conflict_engine import PolicyConflictEngine
from frr.application.proof_excerpt import ExcerptBuilder, attach_excerpts
from frr.application.reachability_engine import ReachabilityEngine
from frr.application.relationship_engine import RelationshipEngine
from frr.application.config_understanding import ConfigUnderstandingAnalyzer, LearnedVocabulary
from frr.application.finding_explainer import FindingExplainer
from frr.application.remediation import RemediationPlanner
from frr.application.review_engine import ReviewEngine
from frr.application.risk_assessment import RiskAssessmentBuilder
from frr.application.rule_positions import (
    apply_positions,
    assign_positions,
    current_vendor,
    inactive_policy_ids,
)
from frr.application.rule_usage import apply_rule_usage, describe_usage
from frr.application.topology import TopologyBuilder
from frr.application.vulnerability_engine import VulnerabilityEngine, locate_software_version
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import (
    Evidence,
    ExplainedFinding,
    Finding,
    KnowledgeVersions,
    ProofStep,
    RelationshipSummary,
    ReviewResult,
)
from frr.domain.severity import severity_rank
from frr.infrastructure.parsers.palo_alto.xml_config import PanoramaHierarchyError
from frr.infrastructure.parsers.registry import ParserRegistry
from frr.infrastructure.parsers.sonicwall.exp_config import looks_like_exp
from frr.infrastructure.usage import UsageExport

_RULE_NAME_TOKENS = re.compile(r'"([^"]+)"|<member>([^<]+)</member>|\bobject(?:-group)?\s+(\S+)')
#: The control a finding id names: ``<context>:FRR-POLICY-006:<acl>:<entry>``.
_CONTROL_ID = re.compile(r"\bFRR-[A-Z0-9]+-\d+\b")


def _rule_object_names(raw: str) -> list[str]:
    """Object names a rule's own text writes: quoted (FortiOS), ``<member>`` (XML), ``object-group X`` (Cisco)."""
    names = []
    for match in _RULE_NAME_TOKENS.finditer(raw):
        name = next(group for group in match.groups() if group)
        if name not in names:
            names.append(name)
    return names


class RawConfigIndex:
    """Locate configuration lines containing a substring, without rescanning.

    Evidence proof matching previously walked all configuration lines once per
    search term.  On a 56,000 line export with 1,655 evidence items that is
    hundreds of millions of interpreted comparisons and was the slowest stage
    of a review.  The lines are joined into one lower-cased buffer so the
    search runs in ``str.find``, and results are memoised because findings
    repeat the same object and policy names.
    """

    def __init__(self, config_text: str) -> None:
        self._lines: list[tuple[int, str]] = []
        lowered: list[str] = []
        for number, line in enumerate(config_text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            self._lines.append((number, stripped))
            lowered.append(stripped.lower())
        self._joined = "\n".join(lowered)
        self._starts: list[int] = []
        offset = 0
        for text in lowered:
            self._starts.append(offset)
            offset += len(text) + 1
        self._cache: dict[str, list[int]] = {}

    def line(self, position: int) -> tuple[int, str]:
        return self._lines[position]

    def lines_containing(self, needle: str) -> list[int]:
        if not needle:
            return []
        cached = self._cache.get(needle)
        if cached is not None:
            return cached
        positions: list[int] = []
        if "\n" in needle:
            # A needle spanning a line break cannot match a single line.
            self._cache[needle] = positions
            return positions
        start = self._joined.find(needle)
        while start != -1:
            position = bisect_right(self._starts, start) - 1
            if not positions or positions[-1] != position:
                positions.append(position)
            start = self._joined.find(needle, start + 1)
        self._cache[needle] = positions
        return positions


class ConfigurationParseError(RuntimeError):
    """Raised when a configuration parsed into a structurally impossible result.

    The FortiOS VDOM defect showed why this matters: the parser returned a
    complete-looking review in which every one of the device's 420 firewall
    policies had been dropped, and the report presented that as "no filtering
    rules configured".  A review that loses the entire rulebase must fail
    rather than be delivered.
    """


class ConfigStatementIndex:
    """Where each configuration statement is declared, scoped to its context.

    A check knows which statement it read -- ``set admintimeout``, ``set
    expire-day``, an interface's ``set allowaccess``. This resolves that
    statement to its line so the report can quote the export rather than a line
    that merely shares a word with the finding.

    Scope matters on a multi-context export: ``set admintimeout`` is declared
    once per VDOM, and quoting the MANAGEMENT VDOM's value under a USERS
    finding would be wrong in exactly the way this class exists to prevent.
    """

    def __init__(self, config_text: str) -> None:
        # (scope, statement) -> line numbers, plus a scope-free index for the
        # single-context exports where no scope is ever supplied.
        self._by_scope: dict[tuple[str, str], list[int]] = {}
        self._lines: dict[int, str] = {}
        self._blocks: dict[int, tuple[str, ...]] = {}
        config_stack: list[str] = []
        edit_stack: list[str] = []
        scope = ""
        for number, raw in enumerate(config_text.splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            lowered = line.lower()
            if lowered.startswith("config "):
                config_stack.append(lowered[7:].strip())
                if config_stack[-1] == "global":
                    scope = "global"
                # The header is itself a statement: `config system snmp
                # community` declares that the community table exists, and it
                # is the only line to quote when the table is what the finding
                # is about.  It was skipped, so the anchor `config system snmp`
                # -- already in the service-statement table -- could never
                # resolve and the check fell through to a looser anchor.
                self._lines[number] = line
                self._blocks[number] = tuple(config_stack[:-1])
                # Every prefix, not the first three words: `config system snmp
                # community` and `config system snmp sysinfo` share those, and
                # the community table is not proved by the sysinfo block.
                # Headers are few and short, so indexing them fully is cheap.
                words = lowered.split()
                for size in range(1, len(words) + 1):
                    key = " ".join(words[:size])
                    self._by_scope.setdefault((scope.lower(), key), []).append(number)
                    self._by_scope.setdefault(("", key), []).append(number)
                continue
            if lowered == "end":
                if config_stack and config_stack.pop() in {"vdom", "global"}:
                    scope = ""
                if edit_stack:
                    edit_stack.pop()
                continue
            if lowered.startswith("edit "):
                name = line[5:].strip().strip('"')
                if config_stack and config_stack[-1] == "vdom":
                    scope = name
                else:
                    edit_stack.append(name.lower())
                continue
            if lowered == "next":
                if edit_stack:
                    edit_stack.pop()
                continue
            self._lines[number] = line
            self._blocks[number] = (*config_stack, *edit_stack)
            for key in self._statements(lowered):
                self._by_scope.setdefault((scope.lower(), key), []).append(number)
                self._by_scope.setdefault(("", key), []).append(number)

    @staticmethod
    def _statements(lowered: str) -> set[str]:
        """The leading forms that name this setting, without its value.

        Several are recorded because the vendors write a setting differently:
        FortiOS ``set admin-telnet enable`` is keyed on ``set admin-telnet``,
        an ASA ``telnet 0.0.0.0 0.0.0.0 outside`` on ``telnet``, and an IOS
        ``ip http server`` on both ``ip`` and ``ip http``. A check can then
        anchor on whichever form its platform uses without knowing the others.
        """
        words = lowered.split()
        if not words:
            return set()
        keys = {words[0]}
        if len(words) > 1:
            keys.add(f"{words[0]} {words[1]}")
        if len(words) > 2:
            keys.add(f"{words[0]} {words[1]} {words[2]}")
        # An XML export writes a setting as `<Tag>value</Tag>`, which carries
        # no whitespace, so the only key was the whole line *including the
        # value*. A check cannot anchor on that without already knowing the
        # answer it is trying to prove, which is why settings read out of
        # Sophos, PAN-OS and SonicWall exports had no quotable line at all.
        if lowered.startswith("<") and not lowered.startswith("</"):
            name = lowered[1:].split(">")[0].split()[0]
            if name:
                keys.add(f"<{name}>")
        return keys

    def locate(
        self,
        anchors: list[str],
        scope: str | None = None,
        subjects: list[str] | None = None,
    ) -> tuple[int, str, str | None] | None:
        """The line declaring one of ``anchors``, for this scope and subject.

        ``subjects`` are the interface or zone the finding is about. A setting
        declared per interface must be proved by *that* interface's line: the
        first ``set allowaccess`` in the file is a true statement about a
        different port, which is exactly the kind of wrong-but-authoritative
        proof this class exists to prevent.

        Two forms are accepted, because the vendors differ. FortiOS declares
        the setting inside the interface block, so the subject is in the block
        path. An ASA writes it flat -- ``telnet 0.0.0.0 0.0.0.0 outside`` --
        so the subject is in the line text. Where the finding names a subject
        and neither form matches, nothing is returned.
        """
        wanted = [value.strip().lower() for value in (subjects or []) if value and len(value.strip()) >= 2]
        fallback: tuple[int, str, str | None] | None = None
        for anchor in anchors:
            statement = anchor.strip().lower()
            # `system password-policy > set warn-days`: the statement only
            # counts inside that block. FortiOS repeats the password settings
            # under `system password-policy-guest-admin`, and its `set warn-days
            # 10` proved "no expiry warning configured" for the admin policy.
            block = None
            if " > " in statement:
                block, statement = (part.strip() for part in statement.rsplit(" > ", 1))
            for key in [((scope or "").lower(), statement), ("", statement)]:
                for number in self._by_scope.get(key, []):
                    if block is not None and block not in self._blocks.get(number, ()):
                        continue
                    line = self._lines[number]
                    if not wanted:
                        return number, line, self._context(number)
                    blocks = self._blocks.get(number, ())
                    if any(subject in blocks for subject in wanted):
                        return number, line, self._context(number)
                    lowered = line.lower()
                    if fallback is None and any(subject in lowered for subject in wanted):
                        fallback = (number, line, self._context(number))
        return fallback

    def _context(self, number: int) -> str | None:
        """The nesting the proof line sits in, rendered for a reader."""
        blocks = self._blocks.get(number, ())
        return " > ".join(blocks) if blocks else None


class RuleDeclarationIndex:
    """Line number of the export line that declares each rule, built in one pass.

    Flow test cases name up to 1,335 rules on a single export.  Locating each
    one through the general proof scorer would re-scan a 2 MB buffer several
    times per rule; a rule's declaration is an exact string, so a single pass
    building a lookup answers all of them.

    Three declaration forms are indexed, because the vendors do not agree:
    the CLI ``edit``/``set name`` pair, an XML name element inside a rule
    element, and -- for an ACL, whose rule *is* a single line -- the line
    itself.
    """

    #: XML elements whose child name element declares a rule.
    _RULE_ELEMENTS = frozenset({"firewallrule", "securitypolicy", "rule", "filter", "policy"})
    #: OPNsense writes ``description`` where pfSense writes ``descr``; Sophos
    #: writes ``Name``. All three name the rule to the operator.
    _NAME_ELEMENTS = frozenset({"name", "descr", "description", "rulename"})

    #: PAN-OS names a rule in an attribute -- `<entry name="ALLOW-DNS" uuid=
    #: "...">` -- inside `<rulebase><security><rules>`. Neither the CLI forms
    #: nor `<Name>` matched it, so on a Palo Alto export not one finding about
    #: a rule could quote the line that declares it: 488 evidence items on one
    #: engagement, every one of them unproved.
    _RULE_CONTAINERS = frozenset({"rules"})
    _NAME_ATTRIBUTE = re.compile(r'\bname="([^"]*)"')

    _OPEN = re.compile(r"^<([A-Za-z][\w.-]*)(?:\s[^>]*)?>$")
    _CLOSE = re.compile(r"^</([A-Za-z][\w.-]*)>$")
    _LEAF = re.compile(r"^<([A-Za-z][\w.-]*)(?:\s[^>]*)?>(.+)</\1>$")
    _CDATA = re.compile(r"^<!\[CDATA\[(.*)\]\]>$", re.S)
    #: Free text an administrator wrote about the rule.  It can say anything --
    #: "Access to TPB Email service from the Internet" -- so a word in it is
    #: never the setting that raised a finding.
    _FREE_TEXT_OPEN = re.compile(r"^<(description|comments?|remarks?)\b[^>/]*>", re.I)
    _FREE_TEXT_CLOSE = re.compile(r"</(description|comments?|remarks?)>\s*$", re.I)
    _FREE_TEXT_CLI = re.compile(r"^(set\s+)?(description|comments?|remark)\s", re.I)

    def __init__(self, config_text: str) -> None:
        self._by_key: dict[str, tuple[int, str] | None] = {}
        self._by_line: dict[str, tuple[int, str] | None] = {}
        #: Each rule's own block, so a finding about the rule can be proved by
        #: the line that carries the condition -- ``set service "rsh"`` --
        #: rather than by the line that carries the rule's name.  Searching for
        #: it file-wide is what produced proofs like ``set
        #: strip-clear-text-padding disable`` for a clear-text finding; inside
        #: the rule's own block there is nothing else it could be.
        self._lines = config_text.splitlines()
        self._block_of: dict[str, tuple[int, int] | None] = {}
        block_start: int | None = None
        block_keys: list[str] = []
        stack: list[list] = []  # [tag, opening line, names declared in it]
        config_stack: list[str] = []
        scope: str | None = None
        for number, raw in enumerate(config_text.splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            lowered = line.lower()
            # An ACL rule is one line, so the line is its own declaration.
            self._record(self._by_line, lowered, (number, line))
            if lowered.startswith("config "):
                config_stack.append(lowered[7:].strip())
                if config_stack[-1] == "global":
                    scope = "global"
                continue
            if lowered in {"end", "next"}:
                if lowered == "next" and block_start is not None:
                    for key in block_keys:
                        self._record(self._block_of, key, (block_start, number))
                    block_start, block_keys = None, []
                if lowered == "end" and config_stack:
                    if config_stack.pop() in {"vdom", "global"}:
                        scope = None
                elif lowered == "next" and config_stack and config_stack[-1] == "vdom":
                    scope = None
                continue
            if lowered.startswith("edit "):
                name = self._unquote(line[5:])
                # A rule name repeats across VDOMs on a multi-context export --
                # `FS-SRVR to NBKB-DR` is declared once in MANAGEMENT and again
                # in VPN, as two different rules. Recording a scoped key as well
                # as the bare one lets the right one be found instead of both
                # being dropped as ambiguous.
                if config_stack and config_stack[-1] == "vdom":
                    scope = name
                    continue
                block_start, block_keys = number, [name, self._scoped(scope, name)]
                self._record(self._by_key, name, (number, line))
                self._record(self._by_key, self._scoped(scope, name), (number, line))
                # The table and the id together. A FortiGate rule with no `set
                # name` is known only by its id, and `edit 80` is declared in a
                # dozen tables; `firewall policy` + 80 is one rule.
                if config_stack:
                    for tabled in {self._paired(scope, config_stack[-1], name), self._paired(None, config_stack[-1], name)}:
                        block_keys.append(tabled)
                        self._record(self._by_key, tabled, (number, line))
                continue
            if lowered.startswith("set name "):
                # `set name` names the rule in the operator's own words, so it
                # is the more recognisable of the two proofs.
                name = self._unquote(line[9:])
                block_keys.extend([name, self._scoped(scope, name)])
                # The id and the name together. Either alone can repeat -- `edit
                # 8` is declared in a dozen tables, and `Web Access` is a policy
                # and also a web-filter object -- and an ambiguous key finds
                # nothing at all.
                if block_start is not None:
                    declared = self._unquote(self._lines[block_start - 1].strip()[5:])
                    for paired in {self._paired(scope, declared, name), self._paired(None, declared, name)}:
                        block_keys.append(paired)
                        self._record(self._by_key, paired, (number, line))
                self._record(self._by_key, name, (number, line))
                self._record(self._by_key, self._scoped(scope, name), (number, line))
                continue
            if not lowered.startswith("<"):
                continue
            leaf = self._LEAF.match(line)
            if leaf:
                if leaf.group(1).lower() in self._NAME_ELEMENTS and (
                    stack and stack[-1][3]
                ):
                    # First occurrence wins here, unlike the CLI forms above. A
                    # repeated XML name is the same rule described twice -- a
                    # NAT entry and the filter entry generated from it, or a
                    # rule and a later reference to it -- whereas a repeated
                    # CLI `edit` key belongs to a different table.
                    value = self._value(leaf.group(2)).lower()
                    self._by_key.setdefault(value, (number, line))
                    stack[-1][2].append(value)
                continue
            # `<hourly />` is an empty element, not the start of one. It
            # matched the open pattern -- the space before `/>` falls inside
            # the attribute part -- and was pushed onto the element stack and
            # never popped, so every tag after it saw the wrong parent. One
            # PAN-OS export carries 468 of them.
            opened = None if line.endswith("/>") else self._OPEN.match(line)
            if opened:
                tag = opened.group(1).lower()
                names: list[str] = []
                declares_rule = tag in self._RULE_ELEMENTS
                attribute = self._NAME_ATTRIBUTE.search(line)
                if attribute and stack and stack[-1][0] in self._RULE_CONTAINERS:
                    name = self._value(attribute.group(1)).lower()
                    if name:
                        self._by_key.setdefault(name, (number, line))
                        names.append(name)
                        declares_rule = True
                stack.append([tag, number, names, declares_rule])
                continue
            closed = self._CLOSE.match(line)
            if closed:
                # An XML rule is an element, not an `edit`/`next` pair, so its
                # span is the open tag to this close tag. Without this the whole
                # block lookup was FortiOS-only and a Sophos rule had no extent
                # at all.
                wanted = closed.group(1).lower()
                # A close tag whose open was never seen must not unwind the
                # stack. `<public-key>-----BEGIN CERTIFICATE-----` opens an
                # element on a line that carries content too, so it matches
                # neither the open nor the leaf pattern and is never pushed --
                # and its `</public-key>` then popped every enclosing element.
                # On one PAN-OS export that emptied the stack at line 654 and
                # left it empty for the remaining 29,000 lines, so no rule
                # inside `<rules>` was ever seen to be inside it.
                if not any(frame[0] == wanted for frame in stack):
                    continue
                while stack:
                    tag, opened_at, names, declares_rule = stack.pop()
                    if declares_rule:
                        for key in names:
                            self._block_of.setdefault(key, (opened_at, number))
                    if tag == wanted:
                        break
        self._index_text_rules()

    #: `set security policies from-zone A to-zone B policy NAME ...` (Junos) and
    #: `set [vsys X] rulebase security rules NAME ...` (PAN-OS set form).
    _SET_RULE = re.compile(
        r"^set\s+(?:security\s+policies\s+(?:from-zone\s+\S+\s+to-zone\s+\S+|global)\s+policy|"
        r"(?:vsys\s+\S+\s+)?rulebase\s+security\s+rules)\s+(\"[^\"]+\"|\S+)",
        re.IGNORECASE,
    )
    #: Brace forms: Junos `policy NAME {`; PAN-OS `NAME [uuid] {` directly in `rules {`.
    _BRACE_POLICY = re.compile(r"^policy\s+(\"[^\"]+\"|\S+)\s*\{$")
    _BRACE_ENTRY = re.compile(r'^("[^"]+"|[^\s{}]+)(?:\s+[0-9a-f-]{36})?\s*\{$')

    def _index_text_rules(self) -> None:
        """Rules declared in Junos / PAN-OS `set` or brace text, where nothing above sees them.

        A rule there is many `set` lines sharing a prefix, or a brace block, so
        neither the `edit`/`next` nor the XML reading found it, and every finding
        about a rule on those exports quoted no line at all.
        """
        current: str | None = None
        start = 0
        stack: list[tuple[str, int, str | None]] = []  # (kind, line, rule name)
        for number, raw in enumerate(self._lines, start=1):
            line = raw.strip()
            match = self._SET_RULE.match(line)
            name = self._unquote(match.group(1)).lower() if match else None
            if name != current:
                if current is not None:
                    self._block_of.setdefault(current, (start, number - 1))
                current, start = name, number
                if name is not None and name not in self._by_key:
                    self._by_key[name] = (number, line)
            if match or not line:
                continue
            if line.endswith("{"):
                policy = self._BRACE_POLICY.match(line)
                entry = self._BRACE_ENTRY.match(line) if stack and stack[-1][0] == "rules" else None
                rule = self._unquote((policy or entry).group(1)).lower() if (policy or entry) else None
                kind = "rules" if line == "rules {" else "rule" if rule else "block"
                stack.append((kind, number, rule))
                if rule and rule not in self._by_key:
                    self._by_key[rule] = (number, line)
            elif line.startswith("}") and stack:
                kind, opened, rule = stack.pop()
                if rule:
                    self._block_of.setdefault(rule, (opened, number))
        if current is not None:
            self._block_of.setdefault(current, (start, len(self._lines)))

    #: FortiOS tables whose `edit <id>` declares a rule.
    RULE_TABLES = (
        "firewall policy", "firewall policy6", "firewall security-policy",
        "firewall proxy-policy", "firewall multicast-policy",
    )

    @staticmethod
    def _paired(scope: str | None, sequence: str, name: str) -> str:
        return f"{(scope or '').lower()}\x00{sequence}\x1f{name}"

    def _record(self, target: dict, key: str, value: tuple[int, str]) -> None:
        key = key.strip().lower()
        if not key:
            return
        if key in target and target[key] != value:
            target[key] = None  # ambiguous: two declarations share this key
            return
        target.setdefault(key, value)

    @classmethod
    def _value(cls, text: str) -> str:
        stripped = text.strip()
        cdata = cls._CDATA.match(stripped)
        return (cdata.group(1) if cdata else stripped).strip()

    @staticmethod
    def _unquote(text: str) -> str:
        return text.strip().strip('"').strip("'").strip()

    @staticmethod
    def _scoped(scope: str | None, name: str) -> str:
        return f"{(scope or '').lower()}\x00{name}" if scope else ""

    def locate(
        self,
        name: str,
        sequence: int | None,
        raw: str | None = None,
        scope: str | None = None,
    ) -> tuple[int, str] | None:
        # An exact whole-line match is the strongest evidence available, so it
        # is tried first; it can only hit where the rule really is one line.
        if raw:
            found = self._by_line.get(raw.strip().lower())
            if found:
                return found
        keys = [
            self._paired(scope, str(sequence), name) if name and sequence is not None else "",
            self._paired(None, str(sequence), name) if name and sequence is not None else "",
            *(
                self._paired(table_scope, table, str(sequence))
                for table in self.RULE_TABLES
                for table_scope in (scope, None)
                if sequence is not None
            ),
            self._scoped(scope, name) if name else "",
            name,
            self._scoped(scope, str(sequence)) if sequence is not None else "",
            str(sequence) if sequence is not None else "",
        ]
        for key in filter(None, keys):
            found = self._by_key.get(key.strip().lower())
            if found:
                return found
        return None

    def setting_in_rule(
        self,
        name: str,
        sequence: int | None,
        scope: str | None,
        tokens: list[str],
    ) -> tuple[int, str] | None:
        """The line inside this rule's block that carries one of ``tokens``.

        A finding about a rule was proved by the line that names the rule --
        ``set name "migrated_vcf_related"`` under a finding that says the rule
        permits ``rsh (tcp/514)``. That locates the rule without demonstrating
        anything, and the first question a client asks is "show me". The rule's
        own block is the only place the condition can be shown without the
        file-wide word matching that produced false proofs before.
        """
        wanted = [token.strip().lower() for token in tokens if token and len(token.strip()) > 1]
        if not wanted:
            return None
        span = self.block_span(name, sequence, scope)
        if not span:
            return None
        start, end = span
        # Anchors are declared most specific first -- `set service` before the
        # looser `service `. Scanning the block once and taking the first line
        # matching *any* of them let the loose one win by being nearer the top
        # of the rule: a finding reading "permits clear-text services: snmp" was
        # proved by `set internet-service disable`, 10 lines above the
        # `set service "PING" "SNMP"` that actually raises it. Each anchor is
        # now tried across the whole block before the next is considered.
        free_text = self._free_text_lines(start, min(end, len(self._lines)))
        for token in wanted:
            for number in range(start, min(end, len(self._lines)) + 1):
                if number in free_text:
                    continue
                line = self._lines[number - 1].strip()
                lowered = line.lower()
                # The name line is what this exists to replace.
                if lowered.startswith(("edit ", "set name ")):
                    continue
                # A bare `<Services>` or `</Services>` is structure, not a
                # setting: it carries no value, so it demonstrates nothing. It
                # also sits one line above the `<Service>HTTP</Service>` that
                # does, and would win on document order.
                if self._OPEN.match(line) or self._CLOSE.match(line):
                    continue
                if self._token_at(lowered, token):
                    return number, line
        return None

    def _free_text_lines(self, start: int, end: int) -> set[int]:
        """Line numbers in ``start..end`` that are a description or comment.

        An XML description can run over several lines (one SFOS rule's ends on
        a line reading ``ATTENTION REQUITED</Description>``), so the lines
        between its open and close tags are free text too.
        """
        lines: set[int] = set()
        inside = False
        for number in range(start, end + 1):
            line = self._lines[number - 1].strip()
            if inside:
                lines.add(number)
                inside = not self._FREE_TEXT_CLOSE.search(line)
                continue
            if self._FREE_TEXT_OPEN.match(line):
                lines.add(number)
                inside = not (self._FREE_TEXT_CLOSE.search(line) or line.endswith("/>"))
            elif self._FREE_TEXT_CLI.match(line):
                lines.add(number)
        return lines

    def block_span(
        self, name: str, sequence: int | None, scope: str | None
    ) -> tuple[int, int] | None:
        """First and last line of this rule's block, as the export writes it.

        A rule is the unit a reader checks -- its action, its zones, its
        services -- so the workspace marks the whole block and not just the one
        line inside it that the finding turns on.
        """
        keys = [
            self._paired(scope, str(sequence), name) if name and sequence is not None else "",
            self._paired(None, str(sequence), name) if name and sequence is not None else "",
            *(
                self._paired(table_scope, table, str(sequence))
                for table in self.RULE_TABLES
                for table_scope in (scope, None)
                if sequence is not None
            ),
            self._scoped(scope, name) if name else "",
            name,
            self._scoped(scope, str(sequence)) if sequence is not None else "",
            str(sequence) if sequence is not None else "",
        ]
        for key in filter(None, keys):
            span = self._block_of.get(key.strip().lower())
            if span:
                return span
        return None

    @staticmethod
    def _token_at(lowered: str, token: str) -> bool:
        """Does the line carry this anchor as a setting, not inside a word?

        A bare substring test made `set internet-`**`service `**`disable` answer
        to the anchor `service `, and `set dstaddr "ZAIN-SERVICES address"`
        answer to `services`. The anchor has to begin where a name begins.
        """
        at = lowered.find(token)
        while at != -1:
            # Position 0 is a boundary. Testing `"" in "-_"` instead is True for
            # the empty string, which rejected every anchor that matched at the
            # start of its own statement.
            starts = at == 0 or not (lowered[at - 1].isalnum() or lowered[at - 1] in "-_")
            # And it has to end where the name ends: the anchor `http` proved a
            # rule by its `<Service>HTTPS</Service>` line, and `smtp` by
            # `<Service>SMTP(S)</Service>`, whichever came first in the rule.
            after = at + len(token)
            ends = (
                not token[-1].isalnum()
                or after >= len(lowered)
                or not (lowered[after].isalnum() or lowered[after] in "-_(")
            )
            if starts and ends:
                return True
            at = lowered.find(token, at + 1)
        return False


class ReviewService:
    def __init__(
        self,
        parsers: ParserRegistry | None = None,
        review_engine: ReviewEngine | None = None,
        ai_engine: AiExplanationEngine | None = None,
        checklist_engine: CustomChecklistEngine | None = None,
        compliance_engine: ComplianceEngine | None = None,
        relationship_engine: RelationshipEngine | None = None,
        benchmark_catalog: BenchmarkCatalog | None = None,
        vulnerability_engine: VulnerabilityEngine | None = None,
        coverage_matrix_builder: CoverageMatrixBuilder | None = None,
        analysis_coverage_builder: AnalysisCoverageBuilder | None = None,
        object_expansion_engine: ObjectExpansionEngine | None = None,
        reachability_engine: ReachabilityEngine | None = None,
        policy_conflict_engine: PolicyConflictEngine | None = None,
        manual_validation_builder: ManualValidationTaskBuilder | None = None,
        flow_assessment_builder: FlowAssessmentBuilder | None = None,
    ) -> None:
        self.parsers = parsers or ParserRegistry()
        self.review_engine = review_engine or ReviewEngine()
        self.ai_engine = ai_engine or AiExplanationEngine()
        self.checklist_engine = checklist_engine or CustomChecklistEngine()
        self.compliance_engine = compliance_engine or ComplianceEngine()
        self.relationship_engine = relationship_engine or RelationshipEngine()
        self.benchmark_catalog = benchmark_catalog or BenchmarkCatalog()
        self.vulnerability_engine = vulnerability_engine or VulnerabilityEngine()
        self.coverage_matrix_builder = coverage_matrix_builder or CoverageMatrixBuilder()
        self.analysis_coverage_builder = analysis_coverage_builder or AnalysisCoverageBuilder()
        self.object_expansion_engine = object_expansion_engine or ObjectExpansionEngine()
        self.reachability_engine = reachability_engine or ReachabilityEngine(self.object_expansion_engine)
        self.policy_conflict_engine = policy_conflict_engine or PolicyConflictEngine()
        self.manual_validation_builder = manual_validation_builder or ManualValidationTaskBuilder()
        self.flow_assessment_builder = flow_assessment_builder or FlowAssessmentBuilder()
        self.rule_catalog = self.review_engine.catalog
        #: Notes for the person who ran the review, from the last call -- a
        #: rule-usage file that did not apply, say.  A service is made per
        #: request, so this belongs to one review.
        self.warnings: list[str] = []

    #: An assessor tool's own output, recognised so it is refused rather than
    #: reviewed.  A Nipper report and the configuration it describes sit in the
    #: same folder, and four of the reports supplied here parsed as a firewall:
    #: one published 16 findings against a "FortiGate" that was a report about
    #: a FortiGate.  A review of a report is not a wrong review, it is a
    #: fabricated one.
    _ASSESSOR_REPORT_MARKERS = (
        re.compile(r'<report\b[^>]*author\s*=\s*["\']nipper["\']', re.IGNORECASE),
        re.compile(r'<meta\s+name=["\']generator["\']\s+content=["\']nipper', re.IGNORECASE),
        re.compile(r"<title>\s*audit report\s*-\s*nipper\s*</title>", re.IGNORECASE),
        # Nipper Studio's XML export is a <document nipperstudio="..."> whose
        # author is an *element*, not an attribute.  One arrived in a batch and
        # was reviewed as a FortiGate with 15 findings.
        re.compile(r"<document\b[^>]*nipperstudio\s*=", re.IGNORECASE),
        re.compile(r"<author>\s*nipper\s*</author>", re.IGNORECASE),
    )

    #: Configurations from a platform FRR does not review.  Recognised so the
    #: file is refused by name rather than claimed by whichever parser matches
    #: a stray word: an F5 BIG-IP export was reviewed as PAN-OS and published
    #: 64 findings about a device whose rulebase had not been read at all.
    _UNSUPPORTED_PLATFORMS = (
        (
            re.compile(r"^(ltm virtual|ltm pool|sys global-settings|security bot-defense)\s", re.IGNORECASE | re.MULTILINE),
            "an F5 BIG-IP (TMOS) configuration",
            "FICORE reviews firewall rulebases; this export describes virtual servers, pools and "
            "application-security policies. F5 BIG-IP is not a supported platform.",
        ),
    )

    def _reject_unsupported_platform(self, config_text: str) -> None:
        # Searched over the whole file: a BIG-IP export opens with analytics and
        # application-security blocks, and the first ``ltm virtual`` can sit
        # hundreds of kilobytes in.
        for marker, name, explanation in self._UNSUPPORTED_PLATFORMS:
            if marker.search(config_text):
                raise ConfigurationParseError(
                    f"This file is {name}. {explanation} Reviewing it under another vendor's "
                    "parser would publish findings about a rulebase that was never read."
                )

    def _reject_assessor_report(self, config_text: str) -> None:
        head = config_text[:300_000]
        for marker in self._ASSESSOR_REPORT_MARKERS:
            if marker.search(head):
                raise ConfigurationParseError(
                    "This file is an audit report produced by another assessment tool, not a "
                    "device configuration. Reviewing it would describe the report rather than "
                    "the firewall. Upload the configuration export the report was generated "
                    "from instead."
                )

    #: A file that announces itself as a vendor XML export.
    _XML_EXPORTS = (
        (re.compile(r"<config\b[^>]*urldb\s*=\s*[\"']paloaltonetworks", re.IGNORECASE), "PAN-OS"),
        (re.compile(r"<opnsense\b|<pfsense\b", re.IGNORECASE), "pf/OPNsense"),
    )

    def _reject_truncated_xml(self, config_text: str) -> None:
        """Refuse a vendor XML export that is not well formed.

        A 4.5 MB PAN-OS backup in one batch is truncated -- a mismatched tag at
        line 60,691 -- so every XML reader returned nothing and the file was
        reviewed as a firewall with no rules at all: 15 findings about a device
        whose 500-rule rulebase was never read.  An export that cannot be
        parsed must say so.
        """
        head = config_text[:4000]
        for marker, vendor in self._XML_EXPORTS:
            if not marker.search(head):
                continue
            try:
                ET.fromstring(config_text)
            except ET.ParseError as error:
                raise ConfigurationParseError(
                    f"This file announces itself as a {vendor} XML export but the XML is not well "
                    f"formed ({error}). The export is truncated or corrupted; nothing in it can be "
                    "read reliably. Re-export the configuration and upload it again."
                ) from error
            return

    def review_config(self, *args, **kwargs) -> ReviewResult:
        token = current_vendor.set(current_vendor.get())
        try:
            return self._review_config(*args, **kwargs)
        finally:
            current_vendor.reset(token)

    def _review_config(
        self,
        config_text: str,
        custom_checklist: str | None = None,
        checklist_mappings: dict[str, str] | None = None,
        usage: UsageExport | None = None,
        usage_filename: str | None = None,
        usage_window_days: int | None = None,
        measure_understanding: bool = False,
    ) -> ReviewResult:
        self.warnings = []
        self._reject_assessor_report(config_text)
        self._reject_unsupported_platform(config_text)
        self._reject_truncated_xml(config_text)
        try:
            inventory = self.parsers.parse_inventory(config_text)
        except PanoramaHierarchyError as error:
            raise ConfigurationParseError(
                f"{error}. Re-export the complete Panorama configuration with readonly "
                "device-group metadata; an effective policy review cannot be produced safely."
            ) from error
        self._verify_rulebase_extracted(config_text, inventory)
        contexts = inventory.contexts or [inventory.primary]
        # FortiOS exports commonly contain an empty implicit ``root`` VDOM
        # alongside the physical target and named VDOMs. Treating that empty
        # container as a review target creates duplicate baseline findings and
        # diverges from assessor tools, which scope only evidence-bearing
        # devices/VDOMs.
        contexts = [
            context
            for context in contexts
            if not (
                inventory.vendor.value == "fortinet_fortigate"
                and context.context_type == "vdom"
                and (context.context_name or "").lower() == "root"
                and not (
                    context.interfaces
                    or context.security_policies
                    or context.routes
                    or context.nat_policies
                    or context.vpn_configuration
                    or context.management_services
                )
            )
        ] or [inventory.primary]
        model = inventory.primary
        # "#N" on a rule means its place in evaluation order, everywhere; the
        # vendor decides what its own rule number is called (reset on return).
        current_vendor.set(inventory.vendor.value)
        for context in {id(item): item for item in [*contexts, model]}.values():
            assign_positions(context)
        if usage is not None:
            # Before expansion, so the expanded copies the checks read carry it.
            applied = apply_rule_usage(
                usage,
                inventory.vendor.value,
                list({id(item): item for item in [*contexts, model]}.values()),
                filename=usage_filename,
                window_days=usage_window_days,
            )
            if applied.warning:
                self.warnings.append(applied.warning)
        expanded_contexts = [self.object_expansion_engine.expanded_model(context) for context in contexts]
        reachability_summary = self.reachability_engine.build(contexts)
        policy_conflict_summary = self.policy_conflict_engine.build(expanded_contexts)
        # Evaluated on the expanded contexts so that a rule's shape is read from
        # resolved addresses and services rather than from object names.
        flow_assessment = self.flow_assessment_builder.build(expanded_contexts)
        observations = ObservationBuilder().build(contexts, expanded_contexts)
        findings = [
            finding
            for finding in self._analyze_contexts(expanded_contexts, contexts)
            if ":FRR-POLICY-003:" not in f":{finding.id}:"
        ]
        shortfall = self._rulebase_shortfall_finding(config_text, contexts)
        if shortfall:
            findings.append(shortfall)
        findings.extend(self.policy_conflict_engine.findings(policy_conflict_summary, contexts))
        findings.extend(self.reachability_engine.findings(reachability_summary))
        findings.extend(self._contextualize_vulnerabilities(contexts))
        if usage is not None:
            self._attach_usage(findings, contexts)
        explained = [self._classify_finding(item) for item in self.ai_engine.explain(findings)]
        manual_tasks = self.manual_validation_builder.build(explained)
        self._attach_raw_proof(explained, config_text, contexts)
        attach_excerpts([evidence for finding in explained for evidence in finding.evidence], config_text)
        self._attach_flow_proof(flow_assessment, config_text)
        # Risk is assigned after explanation so it can read the final severity,
        # and on the result rather than in the report writer so the report, the
        # web UI and the API order findings identically.
        risk_summary = RiskAssessmentBuilder(self.rule_catalog).assign(
            explained, contexts, expanded_contexts
        )
        # Written last, from the proof, risk and manual-validation reason the
        # steps above attached, so the explanation states only proven facts.
        explainer = FindingExplainer()
        explainer.attach(explained, contexts, expanded_contexts, manual_tasks)
        explainer.attach_flow(flow_assessment)
        self._order_findings(explained)
        # The checklist answers each row with a control's verdict, so it needs
        # the findings and the catalog, not just the raw text.
        custom_checks = self.checklist_engine.evaluate(
            config_text,
            custom_checklist,
            findings=explained,
            catalog_titles=self._catalog_titles(),
            confirmed=checklist_mappings,
        )
        coverage_matrix = self.coverage_matrix_builder.build(contexts, len(custom_checks))
        analysis_coverage = self.analysis_coverage_builder.build(inventory, config_text)
        if any(context.rule_usage for context in contexts):
            # Supplied with this review, so no longer out of reach.
            analysis_coverage.unsupported_capabilities = [
                item.replace("rule hit counts, ", "") for item in analysis_coverage.unsupported_capabilities
            ]
        object_expansion = self.object_expansion_engine.build(contexts)
        compliance_summary = self.compliance_engine.summarize(explained)
        relationship_summary = self._relationships(contexts)
        applied_benchmarks = self.benchmark_catalog.profiles_for(contexts)
        summary = self._summary(explained, contexts)
        result = ReviewResult(
            vendor=inventory.vendor.value,
            inventory=model,
            inventory_contexts=contexts,
            applied_benchmarks=applied_benchmarks,
            knowledge_versions=self._knowledge_versions(),
            findings=explained,
            finding_status_counts=self._finding_status_counts(explained),
            manual_validation_tasks=manual_tasks,
            custom_checks=custom_checks,
            compliance_summary=compliance_summary,
            relationship_summary=relationship_summary,
            coverage_matrix=coverage_matrix,
            analysis_coverage=analysis_coverage,
            object_expansion=object_expansion,
            reachability_summary=reachability_summary,
            policy_conflict_summary=policy_conflict_summary,
            flow_assessment=flow_assessment,
            observations=observations,
            risk_summary=risk_summary,
            topology=TopologyBuilder().build(contexts, explained),
            summary=summary,
        )
        result = apply_positions(result)
        # How to fix each finding, in terms of its rule and this vendor.
        result = RemediationPlanner().attach(result)
        update = {
            "device_kind": device_kind(model),
            "context_word": context_word(inventory.vendor.value),
        }
        if measure_understanding:
            # Which statements the tool did not read (see config_understanding).
            # Opt-in: it parses the configuration again once per statement
            # family not measured before, which a scan from the web asks for and
            # unit tests do not.
            try:
                update["config_understanding"] = ConfigUnderstandingAnalyzer(
                    self.parsers.parse_inventory, LearnedVocabulary()
                ).analyze(config_text, inventory.vendor.value)
            except Exception as error:  # never lose a review to this section
                self.warnings.append(f"The not-understood configuration could not be measured: {error}")
        return result.model_copy(update=update)

    def _classify_finding(self, finding: ExplainedFinding) -> ExplainedFinding:
        # A conclusion drawn from a platform default is not observed in the
        # export, so it is never "confirmed" however the wording reads.  Nor is
        # one the control itself declares it cannot settle: that used to be
        # inferred from the words "not confirmed"/"not extracted"/"not
        # detected" appearing in the finding's own title, so the population the
        # whole report rests on was a function of how the controls were worded.
        if finding.requires_manual_validation or finding.evidence_basis == "platform_default":
            status = "manual_validation"
        elif finding.severity.value == "info":
            status = "informational"
        else:
            status = "confirmed"
        return finding.model_copy(update={"assessment_status": status})

    #: A parser may legitimately skip a handful of entries a vendor counts but
    #: the model does not represent (an IPv6-only rule, a template stub). A
    #: shortfall beyond this fraction is treated as extraction loss, because at
    #: that point the reader is being shown a rulebase review that silently
    #: omits rules.
    RULEBASE_SHORTFALL_TOLERANCE = 0.02

    def _verify_rulebase_extracted(self, config_text: str, inventory) -> None:
        expected = self.parsers.count_raw_policy_entries(config_text)
        if not expected:
            return
        extracted = sum(len(context.security_policies) for context in inventory.contexts)
        if extracted:
            return
        raise ConfigurationParseError(
            f"The configuration contains {expected} security policy entries but none could be "
            "parsed, so no rulebase analysis is possible. This is a parser failure, not a "
            "review result. Please report the configuration format."
        )

    @staticmethod
    def _rules_word(count: int) -> str:
        return "1 rule is" if count == 1 else f"{count} rules are"

    def _rulebase_shortfall_finding(self, config_text: str, contexts) -> Finding | None:
        """Report a partial rulebase extraction.

        Total loss raises; a partial loss used to pass silently, so an export
        where the parser recovered 300 of 420 rules produced a confident report
        about a rulebase it had only two thirds of. A rule that was never
        extracted cannot raise a finding, so its silence is not evidence.
        """
        expected = self.parsers.count_raw_policy_entries(config_text)
        if not expected:
            return None
        extracted = sum(len(context.security_policies) for context in contexts)
        if extracted >= expected * (1 - self.RULEBASE_SHORTFALL_TOLERANCE):
            return None
        rule = self.rule_catalog.get("FRR-PARSE-001")
        missing = expected - extracted
        return Finding(
            id="FRR-PARSE-001",
            title=rule.title.format(extracted=extracted, expected=expected),
            severity=rule.severity,
            description=rule.description,
            evidence=[
                Evidence(
                    location="security_policies",
                    detail=f"The export contains {expected} security policy entries; "
                    f"{extracted} {'was' if extracted == 1 else 'were'} parsed. "
                    f"{self._rules_word(missing)} absent from every check in this review.",
                )
            ],
            benchmark_basis=rule.benchmarks,
            compliance=rule.compliance,
            references=rule.references,
            attribution_confidence="confirmed",
        )

    def _catalog_titles(self) -> dict[str, str]:
        """Control id -> its name, with the per-instance placeholder removed.

        A catalog title reads `Allow rule does not log: {policy_name}`; the part
        after the placeholder names one rule, not the condition.
        """
        return {
            control_id: re.sub(r"\{[^}]*\}", "", getattr(rule, "title", "") or "").strip(" :\t")
            for control_id, rule in self.rule_catalog.rules.items()
        }

    @staticmethod
    def _order_findings(findings: list[ExplainedFinding]) -> None:
        """Put the findings in severity order, once, for every consumer.

        Nothing sorted them before: they arrived in whatever order the engines
        emitted, which on a real FortiGate meant 53 severity transitions --
        ``high, medium, low, high, info, medium`` -- and the workspace, the
        report and the API each saw that same jumble. Sorting here rather than
        in the report writer is what makes the three agree.

        Risk breaks ties within a severity, then the title, so two runs over the
        same export produce byte-identical order.
        """
        findings.sort(
            key=lambda finding: (
                severity_rank(finding.severity),
                -((finding.risk.score if finding.risk else 0) or 0),
                finding.title or "",
                finding.context_name or "",
                finding.id or "",
            )
        )

    def _finding_status_counts(self, findings: list[ExplainedFinding]) -> dict[str, int]:
        return {
            status: sum(1 for finding in findings if finding.assessment_status == status)
            for status in ("confirmed", "manual_validation", "informational")
        }

    def _analyze_contexts(
        self,
        contexts: list[CommonFirewallModel],
        raw_contexts: list[CommonFirewallModel] | None = None,
    ) -> list[Finding]:
        """Run the checks, handing each the form of the model it asked for.

        Most checks want addresses resolved.  The object-reference controls want
        the names the operator wrote, which expansion has already replaced.
        """
        findings: list[Finding] = []
        raw = raw_contexts if raw_contexts is not None else contexts
        # One context answers for the appliance. Where the export carries a
        # chassis beside its virtual contexts -- a FortiGate and its VDOMs --
        # that is the chassis. Where every context is virtual, as on a PAN-OS
        # export whose only context is `vsys1`, it is the first: skipping them
        # all left the device's SNMP, NTP and banner unchecked in silence.
        owner = next(
            (context for context in contexts if not context.is_virtual),
            contexts[0] if contexts else None,
        )
        for context, raw_context in zip(contexts, raw, strict=False):
            produced = [
                self._with_context(finding, context)
                for finding in self.review_engine.analyze(context, raw_context, device_scope=context is owner)
            ]
            findings.extend(self._one_per_manager_rule(self._without_inactive_rules(produced, context), context))
        return findings

    #: Proof lines kept on a finding merged across one manager rule's entries.
    _MERGED_PROOF_LINES = 3

    def _one_per_manager_rule(self, findings: list[Finding], context: CommonFirewallModel) -> list[Finding]:
        """Report a rule property once per manager rule, not once per entry.

        Firepower Management Center and Cisco Security Manager compile one rule
        an administrator wrote into many ACEs, one per source x destination x
        service, all carrying the same ``rule-id`` (``SecurityPolicy.rule_uid``).
        A check that reads each ACE raised the same finding for every one: on
        a 38,771-entry FTD one rule produced 1,408 identical "any source"
        findings, 14,344 in all, and the stored review grew to 260 MB, too
        large for the browser to open. The fix belongs to the rule the reader
        edits in the manager, so findings from the same control, with the same
        title and severity, on entries of the same manager rule become one,
        keeping the first entries as proof and counting the rest.
        """
        uid_of = {
            (policy.rulebase_name, policy.sequence): policy.rule_uid
            for policy in context.security_policies
            if policy.rule_uid and policy.sequence is not None
        }
        if not uid_of:
            return findings
        groups: dict[tuple, list[Finding]] = {}
        ordered: list[tuple | Finding] = []
        for finding in findings:
            uid = uid_of.get((finding.rulebase_name, finding.policy_sequence))
            control = _CONTROL_ID.search(finding.id)
            if uid is None or control is None:
                ordered.append(finding)
                continue
            key = (control.group(0), uid, finding.title, finding.severity)
            if key not in groups:
                groups[key] = []
                ordered.append(key)
            groups[key].append(finding)
        merged: list[Finding] = []
        for entry in ordered:
            if isinstance(entry, Finding):
                merged.append(entry)
                continue
            members = groups[entry]
            lead = members[0]
            if len(members) == 1:
                merged.append(lead)
                continue
            proof = [item for member in members[: self._MERGED_PROOF_LINES] for item in member.evidence]
            sequences = [member.policy_sequence for member in members if member.policy_sequence is not None]
            rest = len(members) - self._MERGED_PROOF_LINES
            if rest > 0:
                proof.append(
                    Evidence(
                        location=f"{lead.rulebase_name}:{min(sequences)}-{max(sequences)}",
                        detail=(
                            f"The same condition holds on {rest} more "
                            f"{'entry' if rest == 1 else 'entries'} generated from this rule "
                            f"({entry[1]}), {len(members)} in all, entries {min(sequences)} to "
                            f"{max(sequences)} of {lead.rulebase_name}. One change to the rule "
                            "in the management console fixes all of them."
                        ),
                        device_name=lead.device_name,
                        context_name=lead.context_name,
                        context_type=lead.context_type,
                        proof_status="derived",
                    )
                )
            merged.append(lead.model_copy(update={"evidence": proof}))
        return merged

    #: Rulebase-hygiene controls that are about the rule as written, so they
    #: still apply to a rule whose schedule has ended.
    _HYGIENE_CONTROLS = {"FRR-POLICY-024", "FRR-POLICY-004", "FRR-POLICY-002", "FRR-POLICY-001"}

    def _without_inactive_rules(self, findings: list[Finding], context: CommonFirewallModel) -> list[Finding]:
        """Leave out traffic findings on rules whose schedule has ended.

        Such a rule matches nothing, so "exposes RDP" or "allows a clear-text
        service" about it is not true today -- on a real FortiGate export 59
        findings, 52 of them P2 RDP exposures, were about rules whose one-time
        schedules had ended months before. The rule is reported once, by
        FRR-POLICY-024, which names what the other checks would have said.
        """
        inactive = inactive_policy_ids(context)
        if not inactive:
            return findings
        policy_ids = {policy.id for policy in context.security_policies}
        kept: list[Finding] = []
        left_out: dict[str, list[str]] = {}
        for finding in findings:
            control = re.search(r"FRR-[A-Z]+-\d+", finding.id)
            cited = {item.location for item in finding.evidence if item.location in policy_ids}
            if control and control.group(0) not in self._HYGIENE_CONTROLS and cited and cited <= set(inactive):
                for policy_id in cited:
                    left_out.setdefault(policy_id, []).append(finding.title.split(":", 1)[0])
                continue
            kept.append(finding)
        for finding in kept:
            if "FRR-POLICY-024" in finding.id:
                policy_id = finding.evidence[0].location if finding.evidence else ""
                titles = sorted(set(left_out.get(policy_id, [])))
                if titles:
                    finding.evidence.append(Evidence(
                        location=policy_id,
                        detail="Not reported separately because the rule matches nothing: "
                        + "; ".join(titles) + ". These apply again if the schedule is extended.",
                    ))
        return kept

    def _attach_usage(self, findings: list[Finding], contexts: list[CommonFirewallModel]) -> None:
        """Add the rule's hit count to every finding about one rule.

        "Allows RDP from any source" reads differently at 18,452 hits than at
        none: the first is live exposure, the second a rule to delete.  The
        usage controls state it themselves.
        """
        policies = {
            (context.context_name or context.device_name, policy.id): policy
            for context in contexts
            for policy in context.security_policies
            if policy.usage is not None
        }
        if not policies:
            return
        for finding in findings:
            if "FRR-USAGE-" in finding.id or not finding.evidence:
                continue
            location = finding.evidence[0].location
            policy = policies.get((finding.context_name or finding.device_name, location))
            if policy is not None:
                first = finding.evidence[0]
                finding.evidence.append(Evidence(
                    location=location,
                    detail=describe_usage(policy, named=True),
                    proof_status="usage_export",
                    device_name=first.device_name,
                    context_name=first.context_name,
                    context_type=first.context_type,
                ))

    def _contextualize_vulnerabilities(self, contexts: list[CommonFirewallModel]) -> list[Finding]:
        findings: list[Finding] = []
        by_name = {
            context.context_name or context.device_name or "Default": context
            for context in contexts
        }
        for finding in self.vulnerability_engine.analyze(contexts):
            context_key = finding.id.rsplit(":", 1)[-1]
            context = by_name.get(context_key, contexts[0])
            findings.append(self._with_context(finding, context))
        return findings

    def _with_context(self, finding: Finding, context: CommonFirewallModel) -> Finding:
        prefix = context.context_name or context.device_name
        finding_id = f"{prefix}:{finding.id}" if prefix and not finding.id.startswith(f"{prefix}:") else finding.id
        evidence = [
            Evidence(
                **item.model_dump(exclude={"device_name", "context_name", "context_type"}),
                device_name=context.device_name,
                context_name=context.context_name,
                context_type=context.context_type,
            )
            for item in finding.evidence
        ]
        return Finding(
            **finding.model_dump(
                exclude={
                    "id",
                    "evidence",
                    "device_name",
                    "device_type",
                    "context_name",
                    "context_type",
                    "parent_device_name",
                    "benchmark_basis",
                }
            ),
            id=finding_id,
            evidence=evidence,
            device_name=context.device_name,
            device_type=context.device_type,
            context_name=context.context_name,
            context_type=context.context_type,
            parent_device_name=context.parent_device_name,
            benchmark_basis=self._finding_benchmarks(finding, context),
        )

    #: Wording that means the finding *is* the absence of a statement. No line
    #: in the export can prove one of these, so none is offered: the proof is
    #: that the export never says it.
    _ABSENCE_MARKERS = (
        "not confirmed",
        "not extracted",
        "not detected",
        "not stated",
        "was not",
        "no filtering policies",
        "not restricted",
    )

    def _attach_raw_proof(
        self,
        findings: list[ExplainedFinding],
        config_text: str,
        contexts: list[CommonFirewallModel],
    ) -> None:
        """Quote the export line the finding actually rests on, or quote nothing.

        This used to score every line in the file against words taken from the
        finding's title and evidence, and offer the best scorer as "Config
        proof". On a real FortiGate roughly half of those were wrong in a way
        that read as authoritative: an idle-timeout finding proved by
        ``set buffer "The file %%FILE%% is still being scanned"``, a clear-text
        service finding proved by ``set strip-clear-text-padding disable``, a
        policy-conflict finding proved by ``set ip-conflict-detection disable``.
        Each had simply matched a word.

        A finding is now proved from what raised it, in three tiers, and where
        none applies it carries no snippet at all.
        """
        statements = ConfigStatementIndex(config_text)
        rules = RuleDeclarationIndex(config_text)
        # The rule a policy finding is about, looked up by the id the check put
        # in the evidence location. Taking the name out of the title instead
        # loses the sequence and the raw text, and an ACL rule is only locatable
        # by its raw line.
        policies = {
            policy.id: policy
            for context in contexts
            for policy in context.security_policies
        }
        owners = {policy.id: context for context in contexts for policy in context.security_policies}
        versions = self._software_versions(config_text, contexts)
        objects: ObjectDefinitionIndex | None = None
        excerpts: ExcerptBuilder | None = None
        for finding in findings:
            for evidence in finding.evidence:
                if evidence.matched_values and evidence.location in policies and not evidence.proof_chain:
                    objects = objects or ObjectDefinitionIndex(config_text)
                    excerpts = excerpts or ExcerptBuilder(config_text)
                    self._attach_object_chain(
                        evidence, policies[evidence.location], owners[evidence.location], objects, excerpts, finding.context_name
                    )
                if evidence.raw_snippet or evidence.proof_status == "usage_export":
                    continue
                if evidence.location == "software_version" and self._prove_version(finding, evidence, versions):
                    continue
                self._prove(finding, evidence, statements, rules, policies)
            relation = finding.rule_relation
            if relation is not None:
                # Both rules of a shadow get their block, so each can be opened.
                spans = {
                    evidence.location: (evidence.rule_start_line, evidence.rule_end_line)
                    for evidence in finding.evidence
                    if evidence.rule_start_line
                }
                for side in (relation.earlier, relation.later):
                    side.start_line, side.end_line = spans.get(side.policy_id, (None, None))

    #: Matched values whose object path is followed, per evidence row.
    CHAIN_VALUES = 3

    def _attach_object_chain(
        self,
        evidence: Evidence,
        policy,
        context: CommonFirewallModel,
        objects: "ObjectDefinitionIndex",
        excerpts: "ExcerptBuilder",
        scope: str | None,
    ) -> None:
        """Quote, link by link, how the rule's service reaches each matched port.

        The rule line shows ``set service "MV-SIPN-Swift"``; the group's member
        line and the member's ``set tcp-portrange 49171 80`` are what show
        tcp/80 -- the part a client otherwise has to take on trust.
        """
        engine = self.object_expansion_engine
        expanded = list(engine.expand_policy(context, policy).services)
        # A parser may resolve a service to its port while reading the rule
        # (FortiOS `RDP` -> `tcp/3389`), leaving no object on the path. The
        # names the rule itself writes are then expanded one by one to find
        # the object that states the port.
        for name in _rule_object_names(policy.raw or ""):
            expanded.extend(engine._expand(context, [name], "service", []))
        wanted = {value.lower() for value in evidence.matched_values[: self.CHAIN_VALUES]}
        seen: set[int] = set()
        for item in sorted(expanded, key=lambda value: -len(value.provenance)):
            if item.value.lower() not in wanted:
                continue
            steps = build_chain(objects, list(item.provenance), item.value, scope)
            if not steps or " opens " not in steps[-1].note:
                continue
            wanted.discard(item.value.lower())
            for step in steps:
                if step.line_number in seen:
                    continue
                seen.add(step.line_number)
                evidence.proof_chain.append(
                    ProofStep(
                        line_number=step.line_number,
                        snippet=step.text,
                        note=step.note,
                        excerpt=excerpts.window(step.line_number, step.start, step.end),
                    )
                )
        # A vendor's predefined service is defined in the firmware, not the
        # export; the rule line names it and this states what it opens.
        vendor = str(getattr(context.vendor, "value", context.vendor))
        for value in sorted(wanted):
            note = predefined_note(vendor, value)
            if note:
                evidence.proof_chain.append(ProofStep(line_number=0, snippet=value, note=note))

    @staticmethod
    def _software_versions(
        config_text: str, contexts: list[CommonFirewallModel]
    ) -> dict[str | None, tuple[int | None, str, str | None]]:
        """Each device's firmware version, as the export line that states it.

        A version-based finding (a CVE, or "no advisory covers this version")
        rests on one statement, so it is proved the way every other finding
        is: by quoting that line. A SonicWall ``.exp`` is encoded end to end
        and has no readable line; the decoded ``buildNum`` entry is quoted
        instead and says so.
        """
        encoded = looks_like_exp(config_text[:4096])
        proofs: dict[str | None, tuple[int | None, str, str | None]] = {}
        for context in contexts:
            version = context.os_version
            if not version or context.device_name in proofs:
                continue
            if encoded:
                proofs[context.device_name] = (
                    None,
                    f"buildNum={version}",
                    "the decoded .exp settings (the export itself is encoded)",
                )
                continue
            located = locate_software_version(config_text, version)
            if located:
                proofs[context.device_name] = (*located, None)
        return proofs

    @staticmethod
    def _prove_version(
        finding: ExplainedFinding,
        evidence: Evidence,
        versions: dict[str | None, tuple[int | None, str, str | None]],
    ) -> bool:
        if "FRR-VULN-VERSION-MISSING" in finding.id:
            return False
        proof = versions.get(finding.device_name) or versions.get(finding.parent_device_name)
        if proof is None and len(versions) == 1:
            proof = next(iter(versions.values()))
        if proof is None:
            return False
        evidence.raw_line_number, evidence.raw_snippet, evidence.raw_context = proof
        evidence.proof_status = "config_statement"
        return True

    #: Evidence locations shaped ``<collection>.<object name>``. Anything else
    #: is a field path on the model rather than a named object in the export.
    OBJECT_COLLECTIONS = frozenset(
        {
            "interfaces",
            "address_objects",
            "service_objects",
            "object_groups",
            "routes",
            "zones",
            "certificates",
            "vpn",
            "local_users",
        }
    )

    @classmethod
    def _proof_subjects(cls, finding: ExplainedFinding, evidence: Evidence) -> list[str]:
        """What the proof line has to belong to for it to prove this finding.

        The interface or zone where the finding names one, and the object named
        in the evidence location -- ``service_objects.ALL`` must be proved by
        ``ALL``'s own definition, not by the first ``set tcp-portrange`` in the
        file, which is a true statement about a different object.
        """
        subjects = [finding.interface_name, finding.zone]
        parts = evidence.location.split(".")
        # Only collections that name a configured object. `system_settings.
        # admin_timeout_minutes` is a field path, not an object: treating
        # `admin_timeout_minutes` as a subject means no line can ever match it.
        if len(parts) > 1 and parts[0] in cls.OBJECT_COLLECTIONS:
            subjects.append(parts[1])
        return [value for value in subjects if value]

    def _prove(
        self,
        finding: ExplainedFinding,
        evidence: Evidence,
        statements: "ConfigStatementIndex",
        rules: "RuleDeclarationIndex",
        policies: dict,
    ) -> None:
        scope = finding.context_name
        # 1. The finding is about a rule. Where the check said which values
        #    raise it, the line inside that rule's block carrying one of them
        #    is the proof; otherwise the rule's declaration locates it. The
        #    rule comes first because a value taken from a rule must never be
        #    proved by a line belonging to something else in the file.
        policy = policies.get(evidence.location)
        if policy is not None:
            # Recorded whichever tier below proves the finding, and even where
            # none does: knowing which rule it is worth reading is useful on its
            # own.
            span = rules.block_span(policy.name, policy.sequence, scope)
            if span:
                evidence.rule_start_line, evidence.rule_end_line = span
            if evidence.config_anchor:
                shown = rules.setting_in_rule(
                    policy.name, policy.sequence, scope, list(evidence.config_anchor)
                )
                if shown:
                    evidence.raw_line_number, evidence.raw_snippet = shown
                    evidence.proof_status = "config_statement"
                    return
            located = rules.locate(policy.name, policy.sequence, policy.raw, scope)
            if located:
                evidence.raw_line_number, evidence.raw_snippet = located
                evidence.proof_status = "rule_declaration"
                return
            # The rule could not be found in the export. The statement search
            # below is file-wide: it proved "Web Access permits HTTP unscanned"
            # with policy 43's `set av-profile "Custom_AV"`. A value taken from
            # a rule is never proved by a line outside it.
            evidence.proof_status = "derived"
            return
        # 2. The check named the statement it read.
        if evidence.config_anchor:
            located = statements.locate(
                evidence.config_anchor,
                scope,
                self._proof_subjects(finding, evidence),
            )
            if located:
                evidence.raw_line_number, evidence.raw_snippet, evidence.raw_context = located
                evidence.proof_status = "config_statement"
                return
        # 3. Nothing quotable. Say which kind of "nothing" it is.
        text = f"{finding.title} {evidence.detail}".lower()
        evidence.proof_status = (
            "absent_from_export"
            if any(marker in text for marker in self._ABSENCE_MARKERS)
            else "derived"
        )



    def _attach_flow_proof(self, summary, config_text: str) -> None:
        """Give every rule named by a flow test case its line in the export.

        A test case that reports 297 rules by name leaves the reader searching a
        60,000-line file. The declaration line turns each row into somewhere to
        go.
        """
        index = RuleDeclarationIndex(config_text)
        excerpts: ExcerptBuilder | None = None
        for result in summary.results:
            for reference in [*result.matches, *result.disabled_rules]:
                located = index.locate(
                    reference.policy_name,
                    reference.sequence,
                    reference.raw_rule_line,
                    result.context_name,
                )
                if not located:
                    continue
                reference.raw_line_number, reference.raw_snippet = located
                span = index.block_span(reference.policy_name, reference.sequence, result.context_name)
                if span:
                    reference.rule_start_line, reference.rule_end_line = span
                excerpts = excerpts or ExcerptBuilder(config_text)
                reference.raw_excerpt = excerpts.window(
                    reference.raw_line_number, reference.rule_start_line, reference.rule_end_line
                )

    def _best_raw_match(
        self,
        finding: Finding,
        evidence: Evidence,
        index: "RawConfigIndex",
    ) -> tuple[int, str] | None:
        terms = self._proof_terms(finding, evidence)
        if not terms:
            return None
        # A finding about a named interface or zone can only be proved by a line
        # that names it.  Without this the scorer was free to pick the best-
        # scoring line anywhere in the export: on a 56,000 line FortiGate all 35
        # interface findings were "proved" by lines belonging to something else,
        # among them `edit "default-wids-apscan-enabled"` offered as evidence for
        # 32 different ports.  A snippet that does not mention the finding's own
        # subject is worse than no snippet, because it reads as proof.
        allowed = self._anchored_positions(finding, index)
        if allowed is not None and not allowed:
            return None
        scores: dict[int, int] = {}
        detail = evidence.detail.strip()
        if detail and len(detail) <= 220:
            for position in index.lines_containing(detail.lower()):
                scores[position] = scores.get(position, 0) + 10
        for term in terms:
            hits = index.lines_containing(term)
            if not hits:
                continue
            # A term that appears on hundreds of lines identifies nothing: on one
            # export "security" matched 88 lines and "root" 651, and together they
            # outscored the single line naming the offending rule.  Rare terms are
            # the ones that locate a finding, so they are weighted accordingly and
            # very common ones are ignored.
            if len(hits) > self.PROOF_COMMON_TERM_LIMIT:
                continue
            weight = 6 if len(hits) <= 3 else 3 if len(term) > 4 else 2
            for position in hits:
                scores[position] = scores.get(position, 0) + weight
        if allowed is not None:
            scores = {position: score for position, score in scores.items() if position in allowed}
        scores = {
            position: score
            for position, score in scores.items()
            if not self._is_web_content(index.line(position)[1])
        }
        if not scores:
            return None
        # Scanning in line order and keeping the first strict maximum matches
        # the original sequential scan; lines that match nothing scored zero and
        # could never win, so they no longer need to be visited.
        best_position = min(scores, key=lambda position: (-scores[position], position))
        if scores[best_position] < 3:
            return None
        return index.line(best_position)

    #: Terms matching more than this many configuration lines are treated as
    #: describing the vocabulary of the platform rather than locating a finding.
    PROOF_COMMON_TERM_LIMIT = 40

    def _anchored_positions(self, finding: Finding, index: "RawConfigIndex") -> set[int] | None:
        """Lines that name the interface or zone the finding is about.

        ``None`` means the finding names no such subject and any line may prove
        it.  An empty set means it names one the export never mentions, so
        nothing can.

        Both the interface and its zone count, because a platform may express
        the setting through either: an ASA enables management with
        ``telnet 0.0.0.0 0.0.0.0 outside``, naming the ``nameif`` rather than
        the interface, and that line is the correct proof.
        """
        anchors = [value.strip().lower() for value in (finding.interface_name, finding.zone) if value]
        anchors = [value for value in anchors if len(value) >= 2]
        if not anchors:
            return None
        return {
            position
            for anchor in anchors
            for position in index.lines_containing(anchor)
            if self._names_subject(index.line(position)[1], anchor)
        }

    #: HTML elements that only occur in page content a device serves to users,
    #: never in a configuration statement.  XML-configured platforms such as
    #: Sophos SFOS are unaffected: their elements are `<Interface>`, `<Name>`
    #: and the like, so the list stays specific to web markup.
    WEB_CONTENT_PATTERN = re.compile(
        r"<\s*/?\s*(?:!doctype|html|head|body|title|meta|script|style|div|span|p|br|a|img|form|input)\b",
        re.IGNORECASE,
    )

    def _is_web_content(self, line: str) -> bool:
        """True for a line of served web page text rather than configuration.

        A FortiGate stores its captive-portal and replacement messages inline,
        so `set buffer "<html>..."` is a configuration line whose value is a web
        page.  Those pages mention every word a firewall uses and were being
        returned as proof of unrelated findings.
        """
        return self.WEB_CONTENT_PATTERN.search(line) is not None

    def _names_subject(self, line: str, anchor: str) -> bool:
        """True when ``anchor`` appears in ``line`` as a whole name.

        A substring test would accept `edit "port10"` as proof about `port1`,
        which is the same false-evidence problem one level down.
        """
        pattern = rf"(?<![0-9A-Za-z_.\-]){re.escape(anchor)}(?![0-9A-Za-z_.\-])"
        return re.search(pattern, line, re.IGNORECASE) is not None

    def _proof_terms(self, finding: Finding, evidence: Evidence) -> list[str]:
        stop_words = {
            "keep",
            "first",
            "match",
            "wins",
            "redundant",
            "duplicates",
            "instance",
            "instances",
            "allow",
            "policy",
            "rule",
            "using",
            "broad",
            "source",
            "destination",
            "service",
            "with",
            "from",
            "detected",
            "extracted",
            "confirmed",
            "missing",
            "not",
            "any",
            "all",
            "the",
            "and",
            "or",
        }
        source = f"{finding.title} {evidence.location} {evidence.detail}"
        raw_terms = []
        token = ""
        for char in source:
            if char.isalnum() or char in "._/-":
                token += char
            else:
                if token:
                    raw_terms.append(token)
                token = ""
        if token:
            raw_terms.append(token)
        terms: list[str] = []
        seen: set[str] = set()
        for value in raw_terms:
            term = value.strip().lower()
            if len(term) < 3 or term in stop_words:
                continue
            if term.startswith("frr-") or term in {"security_policies", "management_services"}:
                continue
            if term not in seen:
                seen.add(term)
                terms.append(term)
        return terms[:12]

    def _finding_benchmarks(self, finding: Finding, context: CommonFirewallModel) -> list[str]:
        combined = [*finding.benchmark_basis, *self._benchmark_basis(context)]
        seen: set[str] = set()
        unique: list[str] = []
        for item in combined:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        return unique

    def _benchmark_basis(self, context: CommonFirewallModel) -> list[str]:
        return self.benchmark_catalog.names_for_context(context)

    def _relationships(self, contexts: list[CommonFirewallModel]) -> RelationshipSummary:
        policies = []
        segments = []
        paths = []
        total_links = 0
        unresolved_path_count = 0
        for context in contexts:
            summary = self.relationship_engine.build(context)
            policies.extend(summary.policies)
            segments.extend(summary.topology_segments)
            paths.extend(summary.topology_paths)
            total_links += summary.total_links
            unresolved_path_count += summary.unresolved_path_count
        return RelationshipSummary(
            policies=policies,
            total_links=total_links,
            topology_segments=segments,
            topology_paths=paths,
            unresolved_path_count=unresolved_path_count,
        )

    def _knowledge_versions(self) -> KnowledgeVersions:
        self.vulnerability_engine.refresh()
        return KnowledgeVersions(
            rule_catalog_version=self.benchmark_catalog.catalog_version,
            rule_catalog_fingerprint=self.benchmark_catalog.fingerprint,
            vulnerability_catalog_version=self.vulnerability_engine.catalog_version,
            vulnerability_catalog_fingerprint=self.vulnerability_engine.fingerprint,
            vulnerability_record_count=len(self.vulnerability_engine.records),
        )

    def _summary(self, findings: list, contexts: list[CommonFirewallModel]) -> str:
        target_count = len(contexts)
        if not findings:
            targets = "1 detected review target" if target_count == 1 else f"{target_count} detected review targets"
            return f"No deterministic findings were generated across {targets}."
        counts = {}
        for finding in findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        severity_text = ", ".join(f"{name.title()} {counts[name]}" for name in ("critical", "high", "medium", "low", "info") if counts.get(name))
        findings_text = "1 finding" if len(findings) == 1 else f"{len(findings)} findings"
        targets_text = "1 review target" if target_count == 1 else f"{target_count} review targets"
        return (
            f"Deterministic review assessed {findings_text} across {targets_text}. "
            f"Severity: {severity_text}. Detailed testcase results and evidence are provided below."
        )
