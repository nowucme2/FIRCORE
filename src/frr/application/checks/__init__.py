"""Deterministic checks, one module per family.

Adding a check: write the class in the family module it belongs to and give it
an ``id`` that is in the rule catalog. Declaring the ``id`` registers it; the
engine runs every registered check, so there is no list to keep in step.
"""

from frr.application.checks import (  # noqa: F401  (imported to register the checks)
    authentication,
    hardening,
    inspection,
    management,
    network,
    network_device,
    objects,
    procedural,
    rule_logging,
    rule_scope,
    rule_usage,
    rulebase,
    snmp,
    vpn,
)
from frr.application.checks.base import CHECK_REGISTRY, DeterministicCheck


def all_check_classes() -> list[type[DeterministicCheck]]:
    return list(CHECK_REGISTRY)


def device_scope_control_ids() -> set[str]:
    """Controls configured once for the whole appliance, not per rule.

    Published so a deliverable can tell the difference between a control that
    failed and one that could not be reached because the supplied file is a
    single virtual context.
    """
    return {check.id for check in CHECK_REGISTRY if getattr(check, "scope", "context") == "device"}
