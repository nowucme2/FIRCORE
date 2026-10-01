"""Every part of a rule, looked up in one place.

A control is more than its check. Its title, severity and standards come from
the catalog; its finding from a check class (or one of the engines below); its
fix from a remediation playbook; its device commands from a remediation
subject; its explanation on the private /flow page from a criteria file. These
live where their consumers need them, so this module does not move them -- it
answers "where is each part of FRR-X, and is any missing?" for a rule, and
``tests/test_rule_registry.py`` fails naming the part a new rule forgot.

Adding a rule: catalog entry + check class with that ``id``. The test then says
what else it needs (a playbook or an entry in ``NO_PLAYBOOK``, a remediation
subject, /flow criteria).
"""

from dataclasses import dataclass

from frr.application.checks import all_check_classes
from frr.application.remediation import NO_PLAYBOOK, has_playbook
from frr.application.remediation_commands import subject_decision
from frr.application.rule_catalog import RuleCatalog, RuleDefinition

#: Catalog ids reported by an engine other than the deterministic checks.
ENGINE_EMITTERS: dict[str, str] = {
    "FRR-POLICY-012": "policy_conflict_engine",
    "FRR-POLICY-013": "policy_conflict_engine",
    "FRR-NAT-001": "reachability_engine",
    "FRR-NAT-002": "reachability_engine",
    "FRR-REACH-001": "reachability_engine",
    "FRR-PARSE-001": "review_service",
}


@dataclass(frozen=True)
class RuleParts:
    control_id: str
    catalog: RuleDefinition | None
    #: ``checks.<module>.<Class>`` or the engine module that reports it.
    emitted_by: str | None
    #: True when a specific playbook exists; False when the catalog's own advice
    #: is used on purpose (``NO_PLAYBOOK``); None when nobody has decided.
    playbook: bool | None
    #: ``"exact"``, ``"family"`` or ``None`` (no decision written down), and
    #: the subject it resolves to (``None`` = deliberately no commands).
    cli_decision: str | None
    cli_subject: str | None


def _emitters() -> dict[str, str]:
    found = dict(ENGINE_EMITTERS)
    for check in all_check_classes():
        where = f"checks.{check.__module__.rsplit('.', 1)[-1]}.{check.__name__}"
        for control_id in (check.id, *check.also_emits):
            found.setdefault(control_id, where)
    return found


def rule_parts(control_id: str, catalog: RuleCatalog | None = None) -> RuleParts:
    catalog = catalog or RuleCatalog.load()
    decision, subject = subject_decision(control_id)
    playbook = True if has_playbook(control_id) else (False if control_id in NO_PLAYBOOK else None)
    return RuleParts(
        control_id=control_id,
        catalog=catalog.rules.get(control_id),
        emitted_by=_emitters().get(control_id),
        playbook=playbook,
        cli_decision=decision,
        cli_subject=subject,
    )


def all_rule_parts(catalog: RuleCatalog | None = None) -> list[RuleParts]:
    """One entry per id known to the catalog or emitted by a check."""
    catalog = catalog or RuleCatalog.load()
    ids = set(catalog.rules) | set(_emitters())
    return [rule_parts(control_id, catalog) for control_id in sorted(ids)]


def gaps(catalog: RuleCatalog | None = None) -> dict[str, list[str]]:
    """Rule id -> the parts it is missing. Empty when every rule is complete."""
    missing: dict[str, list[str]] = {}
    for parts in all_rule_parts(catalog):
        problems = []
        if parts.catalog is None:
            problems.append("catalog entry (src/frr/data/akie/benchmark_catalog.json)")
        if parts.emitted_by is None:
            problems.append("check class with this id (src/frr/application/checks/) or ENGINE_EMITTERS entry")
        if parts.playbook is None:
            problems.append("remediation playbook (_PLAYBOOKS) or NO_PLAYBOOK entry (remediation.py)")
        if parts.cli_decision is None:
            problems.append("remediation subject (_SUBJECT_BY_PREFIX, remediation_commands.py; None = no commands)")
        if problems:
            missing[parts.control_id] = problems
    return missing
