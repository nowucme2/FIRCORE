"""What a rule matches on besides addresses and ports.

The redundancy checks compared source, destination and service only. An NGFW
rule also matches on the application, the authenticated user or group, and the
schedule, and two rules that agree on addresses and ports but differ in any of
those match different traffic. Left out, a rule permitting one application read
as shadowed by a rule above it permitting another.

Each qualifier left empty means "all", the way an empty address means any.
"""

_ALWAYS = {"", "always", "any", "all", "all the time"}


def _values(values) -> frozenset[str]:
    return frozenset(str(value).strip().lower() for value in values or [] if str(value).strip())


def qualifier_signature(policy) -> tuple:
    """For duplicate detection: two rules are only identical if these agree."""
    return (
        tuple(sorted(_values(getattr(policy, "applications", None)))),
        tuple(sorted(_values(getattr(policy, "matched_identities", None)))),
        (getattr(policy, "schedule", None) or "always").strip().lower(),
        tuple(sorted(_values(getattr(policy, "source_ports", None)))),
    )


def _set_relation(earlier: frozenset[str], later: frozenset[str]) -> tuple[bool, bool]:
    """(may overlap, earlier covers later) for one set-valued qualifier."""
    if not earlier:
        return True, True
    if not later:
        # The later rule matches everything; the earlier only some of it.
        return True, False
    return bool(earlier & later), later <= earlier


def qualifier_relation(earlier, later) -> tuple[bool, bool]:
    """(may overlap, earlier fully covers later) across applications, identities, schedule.

    Distinctly named applications or groups are taken as not overlapping. That
    can miss an overlap between an application and a category holding it, and
    it is the right side to err on: a missed shadow is housekeeping left in the
    rulebase, a false one is a rule an engineer is told to delete.
    """
    overlap = True
    covers = True
    # A source port is compared by name like the others: `udp/3544` and
    # `udp/1025-65535` are taken as different, which can miss an overlap but
    # never calls one entry the shadow of another it does not cover.
    for attribute in ("applications", "matched_identities", "source_ports"):
        o, c = _set_relation(
            _values(getattr(earlier, attribute, None)), _values(getattr(later, attribute, None))
        )
        overlap = overlap and o
        covers = covers and c
    first = (getattr(earlier, "schedule", None) or "").strip().lower()
    second = (getattr(later, "schedule", None) or "").strip().lower()
    # Time windows cannot be compared from their names, so two schedules may
    # overlap; only an always-on earlier rule, or the same schedule, covers.
    if first not in _ALWAYS and first != second:
        covers = False
    return overlap, covers
