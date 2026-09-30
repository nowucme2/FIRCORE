"""Where a rule sits relative to the network's trust boundary.

Every finding on this tool used to carry the severity of its control and
nothing else, so an `rsh` rule between two internal subnets and an HTTP rule
heading for the internet were both published as High and listed in an
arbitrary order. On the CBE FortiGate that produced 231 High findings from
four distinct controls, which tells a client how much work there is but not
what to do first.

Exposure is the missing half of that judgement. It is derived only from what
the export states, and a rule the evidence cannot place is ``undetermined``
rather than assumed internal -- guessing "internal" would quietly downgrade
real exposures, which is the failure mode that matters here.

Signals, strongest first:

1. A zone the vendor itself types ``WAN`` (Sophos SFOS states zone types).
2. The egress interface of the default route -- the path off this context,
   which is not necessarily the internet: on a bank's FortiGate every VDOM's
   default route may leave over a site-to-site VPN.
3. A public (non-RFC1918) address on either side of the rule.
4. An unrestricted side on an allow rule, which admits whatever can reach it.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from dataclasses import dataclass, field

from frr.application.flow_semantics import address_shape, flatten_address_values, is_negated
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy


#: Rule sides that place no limit on who or what is matched.
_ANY_TOKENS = {"any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0", ""}

#: Zone types a vendor states that are not the trusted internal network.
_UNTRUSTED_ZONE_TYPES = {"WAN", "DMZ", "VPN", "WIFI"}
_INTERNET_ZONE_TYPES = {"WAN"}


@lru_cache(maxsize=200_000)
def _is_public_address(value: str) -> bool:
    """True for a routable address outside the private ranges.

    Reads only a value the shape reader already resolved to a host, subnet or
    range, so an unresolved object name never counts as public.
    """
    shape = address_shape(value)
    if shape.kind not in {"host", "subnet", "range"}:
        return False
    text = shape.label.split("-")[0].strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return not (
        network.is_private
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_reserved
        or network.is_unspecified
    )


def _is_any(values: list[str]) -> bool:
    # "Everything except the internal networks" reaches what "any" reaches.
    return not values or bool({str(v).strip().lower() for v in values} & _ANY_TOKENS) or any(
        is_negated(v) for v in values
    )


@dataclass(frozen=True)
class ContextExposure:
    """What the export says about this context's trust boundary."""

    #: Interfaces that carry the default route -- the internet path.
    egress_interfaces: frozenset[str] = frozenset()
    #: Zone name -> vendor-stated type, upper-cased.
    zone_types: dict[str, str] = field(default_factory=dict)

    def zone_is_internet(self, zone: str) -> bool:
        return self.zone_types.get(zone.strip().lower(), "") in _INTERNET_ZONE_TYPES

    def zone_is_untrusted(self, zone: str) -> bool:
        return self.zone_types.get(zone.strip().lower(), "") in _UNTRUSTED_ZONE_TYPES


@dataclass(frozen=True)
class RuleExposure:
    """Where one rule sits relative to the boundary, and why we say so."""

    #: ``internet`` | ``untrusted`` | ``internal`` | ``undetermined``
    level: str
    #: ``inbound`` | ``outbound`` | ``both`` | ``internal`` | ``unknown``
    direction: str
    #: The statements this conclusion rests on, for the evidence row.
    reasons: tuple[str, ...] = ()

    @property
    def is_external(self) -> bool:
        return self.level in {"internet", "untrusted"}


_UNDETERMINED = RuleExposure("undetermined", "unknown", ("The export does not place this rule relative to the trust boundary.",))


class ExposureEngine:
    """Places each rule relative to the trust boundary, per context."""

    def context_exposure(self, context: CommonFirewallModel) -> ContextExposure:
        egress = {
            str(route.interface).strip().lower()
            for route in context.routes
            if route.interface and self._is_default(route.destination)
        }
        zone_types = {
            str(zone.name).strip().lower(): str(zone.zone_type or "").upper()
            for zone in getattr(context, "zone_details", []) or []
            if zone.name
        }
        return ContextExposure(frozenset(egress), zone_types)

    @staticmethod
    def _is_default(destination: str | None) -> bool:
        text = str(destination or "").strip().lower()
        return text.startswith(("0.0.0.0/0", "0.0.0.0 0.0.0.0", "default", "::/0"))

    def rule_exposure(self, policy: SecurityPolicy, context: ContextExposure) -> RuleExposure:
        """Place one rule, reading the expanded model's addresses."""
        source_side = self._side(policy.sources, policy.source_zones, context)
        destination_side = self._side(policy.destinations, policy.destination_zones, context)
        reasons: list[str] = []
        reasons.extend(f"Source: {reason}" for reason in source_side.reasons)
        reasons.extend(f"Destination: {reason}" for reason in destination_side.reasons)

        levels = {source_side.level, destination_side.level}
        if "internet" in levels:
            level = "internet"
        elif "untrusted" in levels:
            level = "untrusted"
        elif levels == {"internal"}:
            level = "internal"
        else:
            return _UNDETERMINED

        if source_side.level in {"internet", "untrusted"} and destination_side.level == "internal":
            direction = "inbound"
        elif destination_side.level in {"internet", "untrusted"} and source_side.level == "internal":
            direction = "outbound"
        elif level == "internal":
            direction = "internal"
        else:
            direction = "both"
        return RuleExposure(level, direction, tuple(reasons) or ("Placed from the addresses the rule names.",))

    @dataclass(frozen=True)
    class _Side:
        level: str
        reasons: tuple[str, ...]

    def _side(self, values: list[str], zones: list[str], context: ContextExposure) -> "ExposureEngine._Side":
        reasons: list[str] = []
        for zone in zones:
            if context.zone_is_internet(zone):
                return self._Side("internet", (f"zone '{zone}' is typed WAN by the device.",))
            if context.zone_is_untrusted(zone):
                reasons.append(f"zone '{zone}' is typed {context.zone_types.get(zone.strip().lower())}.")
            if zone.strip().lower() in context.egress_interfaces:
                # The egress path, which is not the same as the internet: on the
                # FGT-PRI-01 FortiGate every VDOM's default route leaves over a VPN
                # tunnel to another site, and calling 210 of its rules
                # "internet-facing" would have been simply untrue.  Reserve
                # `internet` for a zone the vendor itself types WAN, or a
                # public address the rule actually names.
                reasons.append(f"'{zone}' carries the default route, so it is this context's egress path.")
        if reasons:
            return self._Side("untrusted", tuple(reasons))

        # Flattened first: object expansion joins a group's members into one
        # string, and a 2,935-character blob shapes as ``unknown``, so a group
        # carrying a public address used to read as private and the rule was
        # rated internal.
        addresses = flatten_address_values(values)
        public = [value for value in addresses if _is_public_address(value)]
        if public:
            shown = ", ".join(public[:3])
            extra = f" and {len(public) - 3} more" if len(public) > 3 else ""
            return self._Side("internet", (f"names public address(es) {shown}{extra}.",))
        if _is_any(addresses):
            return self._Side("untrusted", ("is unrestricted, so it admits whatever can reach the device.",))
        if addresses:
            return self._Side("internal", ("names private addresses only.",))
        return self._Side("undetermined", ())
