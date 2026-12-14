"""Parser for Aruba / HPE switches: ArubaOS-Switch (ProCurve) and AOS-CX.

The two operating systems share a vendor and nothing else in their
configuration grammar, so detection picks one module and the module does the
work: ``procurve.py`` for ArubaOS-Switch (``; JL254A Configuration Editor;
Created on release #WC.16.10.0012``), ``aoscx.py`` for AOS-CX
(``!Version ArubaOS-CX FL.10.10.1020``).

Both are claimed only on markers no Cisco or Junos export carries, with a
strength of 60+ (100 for the export header) so the Cisco IOS parser, which
also matches ``spanning-tree`` and ``ip access-list``, does not win.
"""

from frr.domain.common_model import CommonFirewallModel, FirewallVendor
from frr.infrastructure.parsers.aruba import aoscx, procurve
from frr.infrastructure.parsers.base import VendorParser


def platform(config_text: str) -> str | None:
    """``"aoscx"``, ``"procurve"`` or ``None``."""
    cx, pc = aoscx.detect(config_text), procurve.detect(config_text)
    if not cx and not pc:
        return None
    return "aoscx" if cx >= pc else "procurve"


class ArubaSwitchParser(VendorParser):
    vendor = FirewallVendor.ARUBA
    plugin_name = "aruba"
    capabilities = {"security_policies": True, "interfaces": True, "management": True, "switching": True}

    def can_parse(self, config_text: str) -> bool:
        return platform(config_text) is not None

    def match_strength(self, config_text: str) -> int:
        return max(aoscx.detect(config_text), procurve.detect(config_text))

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        kind = platform(config_text)
        if kind is None:
            return None
        module = aoscx if kind == "aoscx" else procurve
        return module.count_entries(config_text) or None

    def parse(self, config_text: str) -> CommonFirewallModel:
        kind = platform(config_text)
        if kind == "aoscx":
            return aoscx.parse(config_text)
        return procurve.parse(config_text)
