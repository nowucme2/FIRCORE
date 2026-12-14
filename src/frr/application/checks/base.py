"""Shared base class and helpers for the deterministic checks."""

import re
from abc import ABC, abstractmethod

from frr.application.flow_semantics import (
    address_shape,
    display_value,
    flatten_address_values,
    is_negated,
)
from frr.application.rule_catalog import RuleCatalog, RuleDefinition
from frr.application.rule_positions import policy_ref
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


def is_layer2_port(interface) -> bool:
    """True for a switchport, which has no address, zone or policy binding.

    An access port assigned to a VLAN is complete as it stands; assessing it
    against layer-3 interface expectations turns every port on a switch into a
    finding.
    """
    return interface.interface_type == "switchport"


#: Configuration statements that declare a management service, per vendor form.
#: A check names the statement it read so the report can quote that line rather
#: than the best-scoring line that happens to share a word with the finding.
_SERVICE_STATEMENTS = {
    "telnet": ["set admin-telnet", "telnet", "transport input", "set allowaccess", "management telnet"],
    "http": ["set admin-http", "ip http server", "http server", "http", "set allowaccess", "management api http-commands", "protocol http"],
    "https": ["set admin-https", "ip http secure-server", "http server", "set allowaccess"],
    "ssh": ["set admin-ssh", "ssh", "ip ssh", "set allowaccess"],
    "snmp": ["snmp-server", "set allowaccess", "config system snmp"],
    "ftp": ["ftp", "set allowaccess"],
    "tftp": ["tftp-server", "set allowaccess"],
    "finger": ["finger", "set allowaccess"],
    "rsh": ["rsh", "set allowaccess"],
    "rlogin": ["rlogin", "set allowaccess"],
    "xnm-clear-text": ["xnm-clear-text", "set allowaccess"],
}


def service_value_anchors(values: list[str]) -> list[str]:
    """The service values a rule's own lines could carry, most specific first.

    A check offers the value it read so the proof can be the line that states
    it. The expanded model rewrites a service as what it resolved to, and on
    PAN-OS that reads `application-default (smtp)` -- a string no line in the
    export contains. The rule writes `<member>smtp</member>`, so the resolved
    name is offered after the whole value.
    """
    anchors: list[str] = []
    for value in values:
        text = (value or "").strip()
        if not text or text.lower() == "any":
            continue
        anchors.append(text)
        if "(" not in text:
            continue
        for part in re.findall(r"[A-Za-z0-9_.:/-]+", text):
            if len(part) > 2 and part.lower() not in {"application-default", "tcp", "udp"}:
                anchors.append(part)
    return anchors


def service_statements(service: str) -> list[str]:
    key = (service or "").strip().lower()
    return _SERVICE_STATEMENTS.get(key, [key, "set allowaccess"])


def describe_policy(policy, limit: int = 3, first_services: list[str] | None = None) -> str:
    """A rule in one readable line, for the evidence column.

    Evidence used to carry ``policy.raw`` -- the whole rule block joined with
    semicolons, UUIDs and all -- so a reader had to parse vendor syntax to
    learn what the rule permitted:

        Broad service: set status enable; set name "ISO-RULE to MANAGEMENT-VDOM";
        set uuid 67fd0528-80ba-51ef-bf15-25f...

    The evidence table is what a reader looks at first, so it states the rule in
    the terms the finding is about: who, to what, over which service. The exact
    export line is still available as config proof.
    """

    def summarize(values: list[str], addresses: bool = False) -> str:
        if addresses:
            # Count and show individual addresses.  One element can be a whole
            # expanded group, so "and 75 more" used to mean 75 *objects* while
            # the line already showed 207 addresses -- and a single cell reached
            # 3,191 characters in the Word report.
            values = flatten_address_values(values)
        negated = [value for value in values if is_negated(value)]
        if negated and len(negated) == len(values):
            # `dstaddr-negate`: one "any except" for the whole list, not one per value.
            names = [display_value(value)[len("any except "):] for value in negated]
            shown = ", ".join(names[:limit])
            return f"any except {shown}" + (f" and {len(names) - limit} more" if len(names) > limit else "")
        if not values:
            # An empty match list is how every vendor in scope writes "any":
            # Sophos omits <SourceNetworks>, pf omits <source>, FortiOS never
            # leaves it blank at all.  Every check reads it that way -- the
            # broad-scope checks fire *because* the list is empty -- so the
            # evidence has to say the same thing.  Printing "not extracted"
            # here made a finding contradict itself in its own evidence row
            # ("Unrestricted source. Rule ... allows not extracted to ..."),
            # which reads as a parser failure rather than as a real exposure.
            return "any"
        # `10.211.53.11 255.255.255.255` is how FortiOS stores a host and is
        # not how anybody reads one.
        rendered = [address_shape(value).label for value in values] if addresses else [display_value(value) for value in values]
        shown = ", ".join(rendered[:limit])
        extra = len(rendered) - limit
        return f"{shown} and {extra} more" if extra > 0 else shown

    where = ""
    if policy.source_zones or policy.destination_zones:
        where = f" [{summarize(policy.source_zones)} to {summarize(policy.destination_zones)}]"
    number = policy_ref(policy)
    sequence = f" {number}" if number else ""
    state = "" if not policy.disabled else " (disabled)"
    verb = {"allow": "allows", "deny": "denies", "drop": "drops", "reject": "rejects"}.get(
        policy.action, f"{policy.action}s"
    )
    identities = getattr(policy, "matched_identities", None) or []
    who = f", for {summarize(list(identities))}" if identities else ""
    return (
        f'Rule "{policy.name}"{sequence}{state}{where} {verb} '
        f"{summarize(policy.sources, addresses=True)} to "
        f"{summarize(policy.destinations, addresses=True)} on {summarize(_first(policy.services, first_services))}{who}"
    )


def _first(values: list[str], first: list[str] | None) -> list[str]:
    """``values`` with ``first`` moved to the front: the port a finding is about
    must not be folded into "and 2 more"."""
    if not first:
        return values
    wanted = [value for value in values if value in first]
    return wanted + [value for value in values if value not in first]


#: Every concrete check, in the order its module defines it. A class registers
#: itself by declaring an ``id``; abstract helpers (``_RuleLoggingCheck``…) do not.
CHECK_REGISTRY: list[type["DeterministicCheck"]] = []


class DeterministicCheck(ABC):
    id: str

    def __init_subclass__(cls, **kwargs) -> None:
        super().__init_subclass__(**kwargs)
        if "id" in cls.__dict__:
            CHECK_REGISTRY.append(cls)

    #: ``"device"`` marks a control that is configured once for the whole
    #: appliance (FortiOS ``config global``, an ASA system context, a PAN-OS
    #: shared device setting).  Those checks run only against the physical
    #: target: evaluating them again for every virtual context repeats one
    #: device-wide condition N times and, when the virtual context simply does
    #: not carry the setting, reports it as unverifiable.  ``"context"`` marks
    #: a control that is genuinely configured per virtual context.
    scope: str = "context"

    #: ``"expanded"`` receives the model after object expansion, where a policy's
    #: sources and destinations hold resolved addresses -- what almost every
    #: check wants to reason about.  ``"raw"`` receives the parsed model, where
    #: they still hold the object names the operator wrote.  A check about the
    #: object references themselves cannot use the expanded form: a name that
    #: resolved has been replaced by its value and would read as unreferenced.
    model_form: str = "expanded"

    #: Further catalog ids this check reports under, besides its own ``id``
    #: (a variant of the condition the catalog words separately).
    also_emits: tuple[str, ...] = ()

    def __init__(self, catalog: RuleCatalog | None = None) -> None:
        self.catalog = catalog or RuleCatalog.load()

    @property
    def rule(self) -> RuleDefinition:
        return self.catalog.get(self.id)

    @property
    def enabled(self) -> bool:
        return self.rule.enabled

    @abstractmethod
    def run(self, model: CommonFirewallModel) -> list[Finding]:
        raise NotImplementedError

    def policy_target(self, policy) -> dict:
        """Attribution that lets a reader find the rule this finding is about.

        Without the rulebase and sequence a policy finding names a condition but
        not where to fix it, which on a 1,434-rule export means searching by
        name.  Every policy-derived finding carries them.
        """
        return {
            "rulebase_name": policy.rulebase_name,
            "policy_sequence": policy.sequence,
            "interface_name": policy.attached_interface,
            "direction": policy.direction,
        }

    def interface_target(self, interface) -> dict:
        return {
            "interface_name": interface.name,
            "zone": interface.zone,
            "vlan_id": interface.vlan_id,
        }

    def finding(
        self,
        finding_id: str,
        evidence: list[Evidence],
        title_values: dict[str, str] | None = None,
        target_values: dict[str, object] | None = None,
    ) -> Finding:
        rule = self.rule
        # A control that reports the absence of a setting from the export says
        # so in the catalog rather than leaving it to be read out of its own
        # title.  A check that has already decided for this instance -- a rule
        # whose logging setting a manager holds, say -- keeps its own answer.
        fields = dict(target_values or {})
        if rule.assessment == "manual_validation":
            fields.setdefault("requires_manual_validation", True)
            fields.setdefault("evidence_basis", "not_observable")
        return Finding(
            id=finding_id,
            severity=rule.severity,
            # A catalog description states the condition in general. Where a
            # check has measured this particular object -- which protocol,
            # which ports, how many rules use it -- it says that instead, the
            # way `impact_override` already replaces the general impact.
            title=fields.pop("title", None) or rule.title.format(**(title_values or {})),
            description=fields.pop("description", rule.description),
            evidence=evidence,
            benchmark_basis=rule.benchmarks,
            compliance=rule.compliance,
            references=rule.references,
            **fields,
        )


def _join(values: list[str]) -> str:
    """``[a, b, c]`` -> ``"a, b and c"``, for a sentence rather than a list."""
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    return f"{', '.join(values[:-1])} and {values[-1]}"


#: Address values that place no limit on a policy dimension.
_ANY_ADDRESS = {"any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"}


def _is_any_address(values: list[str]) -> bool:
    """True when the dimension is unrestricted, including when it is empty.

    A parser that extracted no value for a dimension has not shown a
    restriction, and the vendors write the unrestricted case as `any`, `all` or
    the default route.
    """
    lowered = {value.strip().lower() for value in values}
    return not lowered or bool(_ANY_ADDRESS.intersection(lowered))
