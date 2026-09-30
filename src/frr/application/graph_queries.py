"""The consultant's rule-review questions, each answered as a graph and a table.

The Relationships tab keeps to what a firewall review asks of the rules
themselves, which the list of findings cannot show on its own: which rule
hides which, which rules clash, which objects are dead or missing, where an
object is used, and where credentials are stored weakly or sent in clear.

Each answer comes back as rows -- one per rule or object, each naming what to
open -- and, where a picture helps, as a small graph: an arrow from the rule
checked first to the rule it hides.  Everything is read from the exported
configuration; only the first ``DRAW_LIMIT`` pairs are drawn, the rows carry
all of them.
"""

from __future__ import annotations

import re
from collections import OrderedDict, defaultdict
from typing import Callable

from pydantic import BaseModel, Field

from frr.application.finding_identity import finding_policy_id
from frr.application.flow_semantics import display_value, flatten_address_values, is_negated
from frr.application.object_expansion import ObjectExpansionEngine
from frr.application.review_engine import UndefinedAddressReferenceCheck, UnusedAddressObjectCheck
from frr.application.rule_positions import assign_positions, inactive_policy_ids, is_never, rule_ref
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import ReviewResult

#: Rules drawn in one graph; the rows list every rule.
DRAW_LIMIT = 30
#: Values drawn per side of one rule before the rest fold into "+N more".
SIDE_LIMIT = 4
#: Rows returned per query.
ROW_LIMIT = 1000

_ALLOW = {"allow", "accept", "permit", "pass"}
_ANY = {"", "any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0", "any4", "any6"}
_BAND_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
_TONE_RANK = {"risk": 0, "warn": 1, "info": 2, "ok": 3}


class QueryNode(BaseModel):
    id: str
    #: internet | zone | endpoint | rule | device | vpn | service | object | group | more
    kind: str
    label: str
    sublabel: str = ""
    #: risk | warn | info | ok -- empty for a neutral node.
    tone: str = ""
    context: str | None = None
    policy_id: str | None = None
    finding_ids: list[str] = Field(default_factory=list)


class QueryEdge(BaseModel):
    source: str
    target: str
    #: from | via | to | reaches | manages | member | uses | shadows | overrides
    kind: str
    label: str = ""
    tone: str = ""


class QueryColumn(BaseModel):
    key: str
    label: str


class QueryResult(BaseModel):
    key: str
    title: str
    question: str
    #: One sentence a reader can act on.
    answer: str
    tone: str = "info"
    #: What the answer counts (rules, interfaces, pairs).
    count: int = 0
    nodes: list[QueryNode] = Field(default_factory=list)
    edges: list[QueryEdge] = Field(default_factory=list)
    columns: list[QueryColumn] = Field(default_factory=list)
    #: Cell text by column key, plus ``_policy_id``, ``_context``, ``_tone``
    #: and ``_finding_ids`` so a row can open its rule and findings.
    rows: list[dict] = Field(default_factory=list)
    #: How the answer was reached, and what it cannot see.
    method: str = ""
    notes: list[str] = Field(default_factory=list)
    drawn: int = 0


class QueryInfo(BaseModel):
    key: str
    title: str
    group: str
    question: str
    count: int = 0
    tone: str = "info"
    #: A parameter the query needs before it can run (``object``), if any.
    parameter: str | None = None
    available: bool = True


class _Query(BaseModel):
    key: str
    title: str
    group: str
    question: str
    method: str
    parameter: str | None = None


QUERIES: list[_Query] = [
    _Query(
        key="shadowed",
        title="Shadowed rules",
        group="Rule order",
        question="Which rules never match, because an earlier rule already takes all their traffic?",
        method=(
            "The firewall checks rules top to bottom and the first match decides. A later rule is "
            "shadowed when an earlier rule in the same rule list covers its source, destination, "
            "service, users, applications and schedule. An exact duplicate is the same case with "
            "identical fields. Fix the earlier rule once and every rule it hides is dealt with."
        ),
    ),
    _Query(
        key="conflicts",
        title="Allow vs block conflicts",
        group="Rule order",
        question="Where does an earlier rule decide the opposite of a later rule for the same traffic?",
        method=(
            "The earlier rule fully covers the later one and the two take opposite actions, so the "
            "later rule's decision never happens."
        ),
    ),
    _Query(
        key="unused-objects",
        title="Unused and missing objects",
        group="Objects",
        question="Which address objects does nothing use, and which names do rules use that are not defined?",
        method=(
            "Unused: address objects no rule, NAT rule or group refers to (objects the platform ships "
            "with are left out). Missing: names a rule uses that resolve to no object, group or "
            "address, so that rule's real scope is unknown. The same lists as findings FRR-OBJECT-001 "
            "and FRR-OBJECT-002."
        ),
    ),
    _Query(
        key="object-reach",
        title="Where an object is used",
        group="Objects",
        question="Which groups hold this object, and which rules use it? Changing it changes all of them.",
        method=(
            "The object, every group that holds it directly or through another group, and every rule "
            "naming the object or one of those groups, as written in the export."
        ),
        parameter="object",
    ),
    _Query(
        key="credentials",
        title="Credentials at risk",
        group="Credentials",
        question="Where are passwords stored weakly, or sent across the network in clear text?",
        method=(
            "Collected from the findings on credentials: accounts with no password or a weak "
            "password hash, and management or SNMP access that sends logins or community strings "
            "in clear text. Each row opens its finding with the configuration line."
        ),
    ),
]
_BY_KEY = {query.key: query for query in QUERIES}


class _Ctx:
    """One context with rules, ready for the queries."""

    def __init__(self, model: CommonFirewallModel, expanded: CommonFirewallModel, label: str, prefix: str) -> None:
        self.model = model
        self.expanded = expanded
        self.label = label
        self.prefix = prefix
        self.inactive = inactive_policy_ids(model)
        self.written = {policy.id: policy for policy in model.security_policies}

    def active(self) -> list[tuple[SecurityPolicy, SecurityPolicy]]:
        """(as written, expanded) for every rule that can take traffic, in evaluation order."""
        schedules = {item.name: item for item in self.model.schedules}
        pairs = []
        for policy in sorted(self.expanded.security_policies, key=lambda item: item.order_key()):
            if policy.disabled or not policy.enforced or policy.id in self.inactive:
                continue
            if is_never(policy.schedule, schedules):
                continue
            pairs.append((self.written.get(policy.id, policy), policy))
        return pairs


class GraphQueryEngine:
    #: Expanded models per review, shared by the queries a session asks.
    _cache: "OrderedDict[str, tuple[ReviewResult, list[_Ctx]]]" = OrderedDict()
    _answers: "OrderedDict[tuple, tuple[ReviewResult, QueryResult]]" = OrderedDict()

    def __init__(self, result: ReviewResult) -> None:
        self.result = result
        self.contexts = self._contexts(result)
        self.findings = self._findings_by_policy(result)

    # ----- public -------------------------------------------------------------

    def catalog(self) -> list[QueryInfo]:
        infos = []
        for query in QUERIES:
            if query.parameter:
                infos.append(QueryInfo(**query.model_dump(include={"key", "title", "group", "question", "parameter"})))
                continue
            answer = self.run(query.key)
            infos.append(
                QueryInfo(
                    **query.model_dump(include={"key", "title", "group", "question"}),
                    count=answer.count,
                    tone=answer.tone,
                )
            )
        return infos

    def run(self, key: str, parameter: str | None = None) -> QueryResult:
        query = _BY_KEY.get(key)
        if query is None:
            raise KeyError(key)
        # The list counts every question, then the page asks for one: on a
        # 38,771-rule export that is the same second of work twice.
        cache_key = (id(self.result), key, (parameter or "").strip().lower() if query.parameter else "")
        cached = self._answers.get(cache_key)
        if cached is not None and cached[0] is self.result:
            return cached[1].model_copy(deep=True)
        handler: Callable[..., QueryResult] = getattr(self, f"_q_{key.replace('-', '_')}")
        result = handler(query, parameter) if query.parameter else handler(query)
        if len(result.rows) > ROW_LIMIT:
            result.notes.insert(0, f"The list shows the first {ROW_LIMIT} of {len(result.rows)}.")
        result.rows = result.rows[:ROW_LIMIT]
        self._answers[cache_key] = (self.result, result)
        while len(self._answers) > 80:
            self._answers.popitem(last=False)
        return result.model_copy(deep=True)

    def objects(self) -> list[dict]:
        """Every address, service and group name, for the object query's picker."""
        seen: dict[str, dict] = {}
        for ctx in self.contexts:
            for item in ctx.model.address_objects:
                seen.setdefault(item.name.lower(), {"name": item.name, "kind": "address", "value": item.value})
            for item in ctx.model.service_objects:
                seen.setdefault(item.name.lower(), {"name": item.name, "kind": "service", "value": f"{item.protocol}/{item.port}" if item.port else item.protocol})
            for group in ctx.model.object_groups:
                seen.setdefault(group.name.lower(), {"name": group.name, "kind": "group", "value": f"{len(group.members)} members"})
        return sorted(seen.values(), key=lambda item: item["name"].lower())

    # ----- setup --------------------------------------------------------------

    @classmethod
    def _contexts(cls, result: ReviewResult) -> list[_Ctx]:
        key = f"{id(result)}"
        cached = cls._cache.get(key)
        if cached is not None and cached[0] is result:
            cls._cache.move_to_end(key)
            return cached[1]
        models = [c for c in (result.inventory_contexts or [result.inventory]) if c.security_policies or c.interfaces]
        many = len(models) > 1
        contexts = []
        expander = ObjectExpansionEngine()
        for index, model in enumerate(models):
            if any(policy.position is None for policy in model.security_policies):
                assign_positions(model)
            try:
                expanded = expander.expanded_model(model) if model.security_policies else model
            except Exception:
                expanded = model
            label = model.context_name or model.device_name or "default"
            contexts.append(_Ctx(model, expanded, label, f"c{index}|" if many else ""))
        cls._cache[key] = (result, contexts)
        while len(cls._cache) > 6:
            cls._cache.popitem(last=False)
        return contexts

    @staticmethod
    def _findings_by_policy(result: ReviewResult) -> dict[tuple[str, str], list]:
        """Open findings per (context, rule id), worst first."""
        contexts: dict[str, set[str]] = defaultdict(set)
        for context in result.inventory_contexts or [result.inventory]:
            for policy in context.security_policies:
                contexts[(context.context_name or "").lower()].add(policy.id)
        every = set().union(*contexts.values()) if contexts else set()
        found: dict[tuple[str, str], list] = defaultdict(list)
        for finding in result.findings:
            if finding.assessment_status == "informational":
                continue
            context = (finding.context_name or "").lower()
            policy_id = finding_policy_id(finding.id, contexts.get(context) or every)
            if policy_id is None:
                continue
            if context in contexts:
                found[(context, policy_id)].append(finding)
            else:
                # A finding that names no context belongs to whichever holds the rule.
                for name, ids in contexts.items():
                    if policy_id in ids:
                        found[(name, policy_id)].append(finding)
        for items in found.values():
            items.sort(key=lambda f: _BAND_RANK.get(f.risk.band if f.risk else "", 9))
        return found

    def _rule_findings(self, ctx: _Ctx, policy_id: str) -> list:
        return self.findings.get(((ctx.model.context_name or "").lower(), policy_id), [])

    # ----- building blocks ------------------------------------------------------

    def _new(self, query: _Query) -> QueryResult:
        return QueryResult(key=query.key, title=query.title, question=query.question, answer="", method=query.method)

    def _rule_node(self, ctx: _Ctx, policy: SecurityPolicy, tone: str = "") -> QueryNode:
        findings = self._rule_findings(ctx, policy.id)
        band = next((f.risk.band for f in findings if f.risk), None)
        return QueryNode(
            id=f"{ctx.prefix}rule:{policy.id}",
            kind="rule",
            label=policy.name,
            sublabel=" · ".join(
                part
                for part in (
                    rule_ref(policy.position, policy.sequence) or "",
                    "allow" if policy.action.lower() in _ALLOW else policy.action,
                    band or "",
                    ctx.label if ctx.prefix else "",
                )
                if part
            ),
            tone=tone or ("risk" if band == "P1" else "warn" if band == "P2" else ""),
            context=ctx.model.context_name,
            policy_id=policy.id,
            finding_ids=[f.id for f in findings[:6]],
        )

    @staticmethod
    def _values(values: list[str]) -> list[str]:
        shown = [display_value(v) for v in values if str(v).strip()]
        return shown or ["any"]

    def _endpoint_nodes(
        self, ctx: _Ctx, values: list[str], side: str, owner: str, zones: list[str] | None = None
    ) -> list[QueryNode]:
        """Boxes for one side of a rule, one per value, scoped to the side's zones.

        Scoped so that the same "any" behind two zones is two boxes: shared, a
        path followed back from one rule ran through it into every other
        rule's zone.
        """
        values = self._values(values)
        named = [z for z in (zones or []) if z.strip().lower() not in _ANY]
        scope = ",".join(sorted(z.lower() for z in named))
        where = f"in {', '.join(named[:2])}{' +' + str(len(named) - 2) if len(named) > 2 else ''}" if named else ""
        if any(v.strip().lower() in _ANY for v in values):
            return [
                QueryNode(
                    id=f"{ctx.prefix}any:{side}@{scope}",
                    kind="endpoint",
                    label="any",
                    sublabel=f"any {side}" + (f" {where}" if where else ""),
                )
            ]
        nodes = [
            QueryNode(id=f"{ctx.prefix}ep:{value.lower()}@{scope}", kind="endpoint", label=value, sublabel=where)
            for value in values[:SIDE_LIMIT]
        ]
        if len(values) > SIDE_LIMIT:
            nodes.append(
                QueryNode(
                    id=f"{ctx.prefix}more:{owner}:{side}",
                    kind="more",
                    label=f"+{len(values) - SIDE_LIMIT} more",
                    sublabel=", ".join(values[SIDE_LIMIT:SIDE_LIMIT + 6]),
                )
            )
        return nodes

    @staticmethod
    def _services_text(values: list[str], limit: int = 3) -> str:
        shown = [display_value(v) for v in values if str(v).strip()] or ["any"]
        if any(v.strip().lower() in _ANY for v in shown):
            return "any service"
        return ", ".join(shown[:limit]) + (f" +{len(shown) - limit}" if len(shown) > limit else "")

    def _row(self, ctx: _Ctx, written: SecurityPolicy, tone: str, **cells) -> dict:
        findings = self._rule_findings(ctx, written.id)
        return {
            "rule": f"{rule_ref(written.position, written.sequence) or ''} {written.name}".strip(),
            "context": ctx.label,
            **cells,
            "_policy_id": written.id,
            "_context": ctx.model.context_name or "",
            "_tone": tone,
            "_finding_ids": [f.id for f in findings[:6]],
            "_band": next((f.risk.band for f in findings if f.risk), None),
            "_position": written.position or 0,
        }

    @staticmethod
    def _rank(rows: list[dict]) -> list[dict]:
        return sorted(
            rows,
            key=lambda r: (
                _TONE_RANK.get(r["_tone"], 9),
                _BAND_RANK.get(r.get("_band") or "", 9),
                r.get("context", ""),
                r.get("_position", 0),
            ),
        )

    def _finish(self, result: QueryResult, nodes: dict[str, QueryNode], rows: list[dict], noun: str) -> QueryResult:
        result.rows = rows
        result.nodes = list(nodes.values())
        # Several rules share an endpoint or zone; one edge per pair is enough.
        unique: dict[tuple, QueryEdge] = {}
        for edge in result.edges:
            key = (edge.source, edge.target, edge.kind)
            if key in unique:
                if edge.label and edge.label not in unique[key].label.split("; "):
                    joined = f"{unique[key].label}; {edge.label}" if unique[key].label else edge.label
                    unique[key].label = joined if len(joined) < 60 else unique[key].label.rstrip(" …") + " …"
                if _TONE_RANK.get(edge.tone, 9) < _TONE_RANK.get(unique[key].tone, 9):
                    unique[key].tone = edge.tone
                continue
            unique[key] = edge
        result.edges = list(unique.values())
        result.count = len(rows)
        if len(self.contexts) > 1:
            result.columns.insert(1, QueryColumn(key="context", label="Context"))
        if result.drawn < len(rows):
            result.notes.insert(
                0,
                f"The graph draws the {result.drawn} {noun} ranked worst first; the table lists all {len(rows)}.",
            )
        return result

    def _pick(self, ranked: list[dict]) -> set[tuple[str, str]]:
        return {(r["_context"], r["_policy_id"]) for r in ranked[:DRAW_LIMIT]}

    # ----- queries ----------------------------------------------------------------

    def _q_shadowed(self, query: _Query) -> QueryResult:
        return self._order_query(query, "full-shadow")

    def _q_conflicts(self, query: _Query) -> QueryResult:
        return self._order_query(query, "action-conflict")

    def _order_query(self, query: _Query, kind: str) -> QueryResult:
        """One row per rule that never decides, beside the rule that takes its traffic.

        Sorted by the earlier rule, so one broad rule hiding ten others reads
        as one fix; the graph draws it as one box with ten arrows.
        """
        result = self._new(query)
        result.columns = [
            QueryColumn(key="earlier", label="Earlier rule (takes the traffic)"),
            QueryColumn(key="later", label="Later rule (never decides)"),
            QueryColumn(key="kind", label="Kind"),
            QueryColumn(key="fix", label="What to do"),
        ]
        by_context = {(c.model.context_name or ""): c for c in self.contexts}
        first_cover: dict[tuple[str, str], tuple] = {}
        for conflict in self.result.policy_conflict_summary.conflicts:
            if conflict.conflict_type != kind:
                continue
            ctx = by_context.get(conflict.context_name or "") or (self.contexts[0] if len(self.contexts) == 1 else None)
            if ctx is None:
                continue
            earlier = ctx.written.get(conflict.earlier_policy_id)
            later = ctx.written.get(conflict.later_policy_id)
            if earlier is None or later is None:
                continue
            # The rule the firewall reaches first is the one that takes the
            # traffic; the others covering it are counted, not listed.
            key = (ctx.model.context_name or "", later.id)
            full = kind != "action-conflict" or "fully controls" in conflict.explanation
            seen = first_cover.get(key)
            if seen is None:
                first_cover[key] = (ctx, earlier, later, 0, full)
            elif earlier.order_key() < seen[1].order_key():
                first_cover[key] = (ctx, earlier, later, seen[3] + 1, full)
            else:
                first_cover[key] = (*seen[:3], seen[3] + 1, seen[4])
        rows = []
        for ctx, earlier, later, others, full in first_cover.values():
            duplicate = kind == "full-shadow" and self._same_match(earlier, later)
            if kind == "action-conflict":
                # Partly: the earlier rule decides only some of the later rule's
                # traffic -- the same clash the rule-order findings list as
                # "overrides", shown here so the counts agree everywhere.
                label = "Fully overridden" if full else "Partly overridden"
                fix = (
                    "Decide which is wanted: move the later rule above the earlier one, or delete it."
                    if full
                    else "Check the shared traffic is meant to get the earlier rule's decision; if not, move the later rule up."
                )
                tone = ("risk" if later.action.lower() not in _ALLOW else "warn") if full else "info"
            else:
                label = "Exact duplicate" if duplicate else "Covered by a broader rule"
                # Short enough to act on; the reasoning is in "Side by side".
                fix = "Delete the later rule." if duplicate else "Delete the later rule, or narrow the earlier one."
                tone = "warn"
            findings = self._rule_findings(ctx, later.id)
            rows.append(
                {
                    "earlier": f"{rule_ref(earlier.position, earlier.sequence) or ''} {earlier.name}".strip(),
                    "later": f"{rule_ref(later.position, later.sequence) or ''} {later.name}".strip()
                    + (f" (also covered by {_n(others, 'more rule')})" if others else ""),
                    "kind": label,
                    "fix": fix,
                    "context": ctx.label,
                    "_policy_id": later.id,
                    "_earlier_id": earlier.id,
                    "_context": ctx.model.context_name or "",
                    "_tone": tone,
                    "_finding_ids": [f.id for f in findings[:6]],
                    "_band": next((f.risk.band for f in findings if f.risk), None),
                    "_position": later.position or 0,
                    "_earlier_position": earlier.position or 0,
                }
            )
        rows.sort(key=lambda r: (_TONE_RANK.get(r["_tone"], 9), r["context"], r["_earlier_position"], r["_position"]))
        nodes: dict[str, QueryNode] = {}
        for row in rows[:DRAW_LIMIT]:
            ctx = by_context.get(row["_context"]) or self.contexts[0]
            earlier, later = ctx.written[row["_earlier_id"]], ctx.written[row["_policy_id"]]
            first = self._rule_node(ctx, earlier)
            second = self._rule_node(ctx, later, row["_tone"])
            if kind == "full-shadow":
                second.sublabel = f"{rule_ref(later.position, later.sequence) or ''} · {'duplicate' if row['kind'] == 'Exact duplicate' else 'covered'}".strip(" ·")
            nodes.setdefault(first.id, first)
            nodes.setdefault(second.id, second)
            result.edges.append(
                QueryEdge(
                    source=first.id,
                    target=second.id,
                    kind="overrides" if kind == "action-conflict" else "shadows",
                    label=f"{earlier.action} beats {later.action}" if kind == "action-conflict" else "",
                    tone=row["_tone"],
                )
            )
        result.drawn = min(len(rows), DRAW_LIMIT)
        causes = len({(r["_context"], r["_earlier_id"]) for r in rows})
        if rows:
            result.tone = "risk" if any(r["_tone"] == "risk" for r in rows) else "warn"
            if kind == "full-shadow":
                duplicates = sum(1 for r in rows if r["kind"] == "Exact duplicate")
                result.answer = (
                    f"{_n(len(rows), 'rule')} never {_verb(len(rows), 'matches', 'match')}, hidden by "
                    f"{_n(causes, 'earlier rule')}"
                    + (f"; {duplicates} of them {_verb(duplicates, 'is an exact duplicate', 'are exact duplicates')}." if duplicates else ".")
                )
            else:
                fully = sum(1 for r in rows if r["kind"] == "Fully overridden")
                partly = len(rows) - fully
                parts = []
                if fully:
                    parts.append(f"{_n(fully, 'rule')} never {_verb(fully, 'gets', 'get')} to decide")
                if partly:
                    parts.append(f"{_n(partly, 'rule')} {_verb(partly, 'is', 'are')} partly overridden")
                result.answer = (
                    " and ".join(parts)
                    + f": {_n(causes, 'earlier rule')} {_verb(causes, 'takes', 'take')} the traffic with the opposite action."
                )
        else:
            result.tone = "ok"
            result.answer = "No rule is shadowed by an earlier one." if kind == "full-shadow" else "No earlier rule decides the opposite of a later rule for any of the same traffic."
        for note in self.result.policy_conflict_summary.not_analysed:
            result.notes.append(note)
        return self._finish(result, nodes, rows, "pairs")

    @staticmethod
    def _same_match(first: SecurityPolicy, second: SecurityPolicy) -> bool:
        def norm(values):
            return frozenset(str(v).strip().lower() for v in values or ["any"])

        return (
            first.action.lower() == second.action.lower()
            and all(
                norm(getattr(first, name)) == norm(getattr(second, name))
                for name in ("sources", "destinations", "services", "source_zones", "destination_zones")
            )
        )

    def _q_unused_objects(self, query: _Query) -> QueryResult:
        result = self._new(query)
        result.columns = [
            QueryColumn(key="object", label="Object"),
            QueryColumn(key="state", label="Problem"),
            QueryColumn(key="detail", label="Detail"),
            QueryColumn(key="fix", label="What to do"),
        ]
        unused_check, missing_check = UnusedAddressObjectCheck(), UndefinedAddressReferenceCheck()
        rows = []
        for ctx in self.contexts:
            for name, users in sorted(missing_check.undefined(ctx.model).items()):
                rows.append(
                    {
                        "object": name, "context": ctx.label, "state": "Missing",
                        "detail": f"Used by {_n(len(users), 'rule')}: {', '.join(users[:3])}{' …' if len(users) > 3 else ''}",
                        "fix": "Define the object, or correct the name in the rule. Until then the rule's real scope is unknown.",
                        "_tone": "warn", "_context": ctx.model.context_name or "", "_policy_id": None, "_finding_ids": [],
                    }
                )
            for item in unused_check.unused(ctx.model):
                rows.append(
                    {
                        "object": item.name, "context": ctx.label, "state": "Unused",
                        "detail": f"= {item.value}",
                        "fix": "Remove it if nothing outside this firewall needs it.",
                        "_tone": "info", "_context": ctx.model.context_name or "", "_policy_id": None, "_finding_ids": [],
                    }
                )
        missing = sum(1 for r in rows if r["state"] == "Missing")
        unused = len(rows) - missing
        result.rows = rows
        result.count = len(rows)
        if len(self.contexts) > 1:
            result.columns.insert(1, QueryColumn(key="context", label="Context"))
        if rows:
            result.tone = "warn" if missing else "info"
            result.answer = (
                (f"{_n(missing, 'name')} used by rules {_verb(missing, 'is', 'are')} not defined" if missing else "")
                + ("; " if missing and unused else "")
                + (f"{_n(unused, 'address object')} {_verb(unused, 'is', 'are')} not used by anything" if unused else "")
                + "."
            )
            result.answer = result.answer[0].upper() + result.answer[1:]
        else:
            result.tone = "ok"
            result.answer = "Every address object is used, and every name a rule uses is defined."
        return result

    #: The findings about credentials: stored weakly, or sent in clear text.
    _CREDENTIAL_CONTROLS = {
        "FRR-AUTH-003": "Stored weakly",
        "FRR-AUTH-005": "Stored weakly",
        "FRR-MGMT-001": "Sent in clear text",
        "FRR-MGMT-002": "Sent in clear text",
        "FRR-MGMT-004": "Sent in clear text",
    }

    def _q_credentials(self, query: _Query) -> QueryResult:
        result = self._new(query)
        result.columns = [
            QueryColumn(key="issue", label="Issue"),
            QueryColumn(key="how", label="Risk"),
            QueryColumn(key="where", label="Where"),
        ]
        rows = []
        for finding in self.result.findings:
            control = re.search(r"FRR-[A-Z]+-\d+", finding.id)
            if not control or control.group(0) not in self._CREDENTIAL_CONTROLS:
                continue
            if finding.assessment_status != "confirmed":
                continue  # "not stated in the export" is not a credential at risk
            evidence = finding.evidence[0] if finding.evidence else None
            band = finding.risk.band if finding.risk else None
            rows.append(
                {
                    "issue": finding.title,
                    "how": self._CREDENTIAL_CONTROLS[control.group(0)],
                    "where": _short(f"{evidence.location}: {evidence.detail}" if evidence else (finding.context_name or ""), 160),
                    "context": finding.context_name or finding.device_name or "",
                    "_tone": "risk" if band == "P1" else "warn",
                    "_context": finding.context_name or "",
                    "_policy_id": None,
                    "_finding_ids": [finding.id],
                    "_band": band,
                }
            )
        rows.sort(key=lambda r: (_TONE_RANK.get(r["_tone"], 9), r["how"], r["issue"]))
        result.rows = rows
        result.count = len(rows)
        if len(self.contexts) > 1:
            result.columns.insert(1, QueryColumn(key="context", label="Context"))
        if rows:
            weak = sum(1 for r in rows if r["how"] == "Stored weakly")
            clear = len(rows) - weak
            result.tone = "risk" if any(r["_tone"] == "risk" for r in rows) else "warn"
            parts = []
            if weak:
                parts.append(f"{_n(weak, 'finding')} on passwords stored weakly")
            if clear:
                parts.append(f"{_n(clear, 'finding')} on logins or community strings sent in clear text")
            result.answer = " and ".join(parts).capitalize() + "."
        else:
            result.tone = "ok"
            result.answer = "No finding on weakly stored passwords or credentials sent in clear text."
        result.notes.append(
            "Pre-shared VPN keys, RADIUS/TACACS keys and a password reused in several places are not "
            "read from exports yet."
        )
        return result

    def _q_object_reach(self, query: _Query, parameter: str | None) -> QueryResult:
        result = self._new(query)
        result.columns = [
            QueryColumn(key="rule", label="Rule"),
            QueryColumn(key="via", label="Named through"),
            QueryColumn(key="field", label="Used as"),
            QueryColumn(key="from", label="From"),
            QueryColumn(key="to", label="To"),
            QueryColumn(key="service", label="Service"),
        ]
        name = (parameter or "").strip()
        if not name:
            result.answer = "Choose an object or group to see where it is used."
            return result
        wanted = name.lower()
        rows = []
        nodes: dict[str, QueryNode] = {}
        found = False
        for ctx in self.contexts:
            groups = {g.name.lower(): g for g in ctx.model.object_groups}
            parents: dict[str, set[str]] = defaultdict(set)
            for group in ctx.model.object_groups:
                for member in group.members:
                    parents[member.lower()].add(group.name.lower())
            known = (
                wanted in groups
                or any(o.name.lower() == wanted for o in ctx.model.address_objects)
                or any(o.name.lower() == wanted for o in ctx.model.service_objects)
            )
            # The object, and every group holding it directly or through another.
            holders: dict[str, str] = {wanted: ""}
            frontier = [wanted]
            while frontier:
                current = frontier.pop()
                for parent in parents.get(current, ()):
                    if parent not in holders:
                        holders[parent] = current
                        frontier.append(parent)
            if not known and len(holders) == 1 and not any(
                wanted in {v.lower() for v in (*p.sources, *p.destinations, *p.services)} for p in ctx.model.security_policies
            ):
                continue
            found = True
            label_of = {g.name.lower(): g.name for g in ctx.model.object_groups}
            root = QueryNode(
                id=f"{ctx.prefix}obj:{wanted}",
                kind="group" if wanted in groups else "object",
                label=label_of.get(wanted, name),
                sublabel=self._object_value(ctx, wanted),
                tone="info",
                context=ctx.model.context_name,
            )
            nodes.setdefault(root.id, root)
            for holder, child in holders.items():
                if holder == wanted:
                    continue
                node = QueryNode(
                    id=f"{ctx.prefix}obj:{holder}",
                    kind="group",
                    label=label_of.get(holder, holder),
                    sublabel=f"{len(groups[holder].members)} members" if holder in groups else "",
                    context=ctx.model.context_name,
                )
                nodes.setdefault(node.id, node)
                result.edges.append(QueryEdge(source=f"{ctx.prefix}obj:{child}", target=node.id, kind="member", label="member of"))
            active = {p.id for p, _ in ctx.active()}
            for policy in sorted(ctx.model.security_policies, key=lambda p: p.order_key()):
                uses = []
                for field, values in (("source", policy.sources), ("destination", policy.destinations), ("service", policy.services)):
                    for value in values:
                        target = value.lower()[4:] if is_negated(value) else value.lower()
                        if target in holders:
                            uses.append((field, target))
                if not uses:
                    continue
                allow = policy.action.lower() in _ALLOW
                live = policy.id in active
                tone = ("warn" if allow else "info") if live else "ok"
                row = self._row(
                    ctx, policy, tone,
                    via=", ".join(dict.fromkeys(label_of.get(t, name) for _, t in uses)),
                    field=", ".join(dict.fromkeys(f for f, _ in uses)) + ("" if live else " (rule inactive)"),
                    **{
                        "from": self._side_text(policy.source_zones, policy.sources),
                        "to": self._side_text(policy.destination_zones, policy.destinations),
                        "service": self._services_text(policy.services, 4),
                    },
                )
                rows.append((row, ctx, policy, uses))
        ranked = self._rank([r[0] for r in rows])
        drawn = self._pick(ranked)
        for row, ctx, policy, uses in rows:
            if (row["_context"], row["_policy_id"]) not in drawn:
                continue
            rule = self._rule_node(ctx, policy)
            nodes.setdefault(rule.id, rule)
            for field, target in uses:
                result.edges.append(QueryEdge(source=f"{ctx.prefix}obj:{target}", target=rule.id, kind="uses", label=f"as {field}"))
            if any(field == "source" for field, _ in uses) or any(field == "service" for field, _ in uses):
                for destination in self._endpoint_nodes(ctx, policy.destinations, "destination", policy.id, policy.destination_zones):
                    if f"ep:{wanted}@" in destination.id:
                        continue
                    nodes.setdefault(destination.id, destination)
                    result.edges.append(QueryEdge(source=rule.id, target=destination.id, kind="reaches", label=self._services_text(policy.services)))
            elif any(field == "destination" for field, _ in uses):
                result.edges.append(QueryEdge(source=rule.id, target=f"{ctx.prefix}obj:{wanted}", kind="reaches", label=self._services_text(policy.services)))
        result.drawn = len(drawn)
        if not found:
            result.tone = "info"
            result.answer = f"No object, group or rule value named “{name}” is in this export."
            return result
        groups_holding = sum(1 for n in nodes.values() if n.kind == "group") - (1 if any(n.id.endswith(f"obj:{wanted}") and n.kind == "group" for n in nodes.values()) else 0)
        if ranked:
            allow = sum(1 for r in ranked if r["_tone"] == "warn")
            result.tone = "info"
            result.answer = (
                f"“{name}” is used by {_n(len(ranked), 'rule')}"
                + (f", directly or through {_n(groups_holding, 'group')}" if groups_holding > 0 else "")
                + f"; {_of(allow, len(ranked)) if allow else 'none of them'} {_verb(allow if len(ranked) > 1 else 1, 'is an active allow rule', 'are active allow rules')}. Changing the object changes {'it' if len(ranked) == 1 else 'all of them'}."
            )
        else:
            result.tone = "ok"
            result.answer = f"“{name}” is not used by any rule" + (f", though {groups_holding} group{'s' if groups_holding != 1 else ''} hold it." if groups_holding > 0 else "; it can be removed.")
        return self._finish(result, nodes, ranked, "rules")

    # ----- small helpers ------------------------------------------------------------

    def _side_text(self, zones: list[str], values: list[str]) -> str:
        shown = self._values(values)
        text = ", ".join(shown[:3]) + (f" +{len(shown) - 3}" if len(shown) > 3 else "")
        zone_text = ", ".join(z for z in zones if z)
        return f"{zone_text}: {text}" if zone_text else text

    @staticmethod
    def _object_value(ctx: _Ctx, wanted: str) -> str:
        for item in ctx.model.address_objects:
            if item.name.lower() == wanted:
                return item.value
        for item in ctx.model.service_objects:
            if item.name.lower() == wanted:
                return f"{item.protocol}/{item.port}" if item.port else item.protocol
        for group in ctx.model.object_groups:
            if group.name.lower() == wanted:
                return f"group of {len(group.members)}"
        return ""


def _n(count: int, singular: str, plural: str | None = None) -> str:
    return f"{count} {singular if count == 1 else plural or singular + 's'}"


def _verb(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


def _of(part: int, whole: int) -> str:
    """``3 of them``; ``it`` when the whole is one; ``all of them`` when every one."""
    if whole == 1:
        return "it"
    if part == whole:
        return "both" if whole == 2 else "all of them"
    return f"{part} of them"


def _short(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip(", ") + "…"
