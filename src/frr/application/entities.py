"""What kind of thing a name is: a firewall, a router, a switch, a virtual context.

The interface tags every device name with its kind, so a reader never has to
guess whether "BAH-DMZ-SW" is a firewall or a switch. Firewall platforms are
firewalls by definition; a Cisco IOS export is a switch when it configures
switch ports (``switchport``, access/trunk modes, spanning-tree edge ports) and
a router otherwise.
"""

from __future__ import annotations

from frr.domain.common_model import CommonFirewallModel

_FIREWALL_VENDORS = {
    "sophos_firewall", "fortinet_fortigate", "palo_alto_networks", "cisco_asa", "cisco_firepower",
    "juniper_srx", "check_point", "sonicwall", "pfsense", "opnsense",
}

#: What each platform calls a virtual firewall inside one device.
_CONTEXT_WORD = {
    "fortinet_fortigate": "VDOM",
    "palo_alto_networks": "VSYS",
    "cisco_asa": "Context",
    "cisco_firepower": "Context",
    "juniper_srx": "Logical system",
}


def device_kind(model: CommonFirewallModel) -> str:
    vendor = model.vendor.value if hasattr(model.vendor, "value") else str(model.vendor)
    if vendor in _FIREWALL_VENDORS:
        return "firewall"
    if vendor == "cisco_ios":
        switchports = sum(
            1 for i in model.interfaces
            if i.switchport_mode or i.portfast_enabled or i.bpdu_guard_enabled or i.port_security_enabled
        )
        # Switch ports, or VLAN interfaces (SVIs), mark a switch; a router has neither.
        svis = any(i.name.lower().startswith("vlan") for i in model.interfaces)
        return "switch" if switchports or svis else "router"
    return "device"


def context_word(vendor: str) -> str:
    return _CONTEXT_WORD.get(vendor, "Context")
