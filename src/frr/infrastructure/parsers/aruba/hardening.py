"""Switch hardening items for Aruba / HPE switches: fills HardeningSettings.vendor_items.

Dispatches to the ArubaOS-Switch (ProCurve) or AOS-CX reader; each states the
platform defaults it relies on in its module docstring.
"""

from frr.domain.common_model import CommonFirewallModel, HardeningSettings
from frr.infrastructure.parsers.aruba import aoscx, procurve


def read_aruba(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    os_name = next((context.os_name for context in contexts if context.os_name), None)
    if os_name == aoscx.OS_NAME:
        return aoscx.read(config_text, contexts)
    if os_name == procurve.OS_NAME:
        return procurve.read(config_text, contexts)
    return HardeningSettings()
