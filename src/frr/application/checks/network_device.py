"""Switch and router controls (2026-12-10).

Every control here is read by a vendor reader in ``parsers/hardening.py`` (or
the reader of a switch/router platform) and filed under its id in
``HardeningSettings.vendor_items``.  A control whose id is absent was not
assessed for that platform and stays silent; an empty list means it was
assessed and passed.

Controls whose condition is the same thing seen on many ports (native VLAN 1
on 24 trunks) set ``group_noun`` and report once, with one evidence row per
port, rather than 24 findings an engineer fixes with one template change.
"""

from frr.application.checks.hardening import _VendorItemCheck

# -- Layer 2 ------------------------------------------------------------------ #


class DhcpSnoopingCheck(_VendorItemCheck):
    id = "FRR-L2-008"


class DynamicArpInspectionCheck(_VendorItemCheck):
    id = "FRR-L2-009"


class StormControlCheck(_VendorItemCheck):
    id = "FRR-L2-010"


class VtpWithoutPasswordCheck(_VendorItemCheck):
    id = "FRR-L2-011"


class NativeVlanOneCheck(_VendorItemCheck):
    id = "FRR-L2-012"
    group_noun = "trunks"


class AccessPortsInVlanOneCheck(_VendorItemCheck):
    id = "FRR-L2-013"
    group_noun = "access ports"


class TrunkAllowsAllVlansCheck(_VendorItemCheck):
    id = "FRR-L2-014"
    group_noun = "trunks"


class IpSourceGuardCheck(_VendorItemCheck):
    id = "FRR-L2-015"


# -- Routing ------------------------------------------------------------------ #


class BgpMaximumPrefixCheck(_VendorItemCheck):
    id = "FRR-ROUTE-005"
    group_noun = "BGP neighbors"


class BgpInboundFilterCheck(_VendorItemCheck):
    id = "FRR-ROUTE-006"
    group_noun = "BGP neighbors"


class RoutingPassiveDefaultCheck(_VendorItemCheck):
    id = "FRR-ROUTE-007"


# -- Router / switch hardening ----------------------------------------------- #


class SourceRoutingCheck(_VendorItemCheck):
    id = "FRR-SERVICE-007"


class LegacyServicesCheck(_VendorItemCheck):
    id = "FRR-SERVICE-008"
    group_noun = "services"


class IcmpRedirectsCheck(_VendorItemCheck):
    id = "FRR-INTF-005"
    group_noun = "interfaces"


class DirectedBroadcastCheck(_VendorItemCheck):
    id = "FRR-INTF-006"
    group_noun = "interfaces"


class ProxyArpRoutedCheck(_VendorItemCheck):
    id = "FRR-INTF-007"
    group_noun = "interfaces"


class ControlPlanePolicingCheck(_VendorItemCheck):
    id = "FRR-MGMT-013"


class TcpKeepalivesCheck(_VendorItemCheck):
    id = "FRR-MGMT-014"


class EnablePasswordCheck(_VendorItemCheck):
    id = "FRR-AUTH-013"


class PasswordEncryptionServiceCheck(_VendorItemCheck):
    id = "FRR-AUTH-014"
