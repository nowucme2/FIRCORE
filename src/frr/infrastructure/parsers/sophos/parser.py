from frr.domain.common_model import FirewallVendor
from frr.infrastructure.parsers.generic import HeuristicParser


class SophosParser(HeuristicParser):
    plugin_name = "sophos"
    capabilities = {"xml": True, "security_policies": True, "interfaces": True}

    def __init__(self) -> None:
        super().__init__(FirewallVendor.SOPHOS, ("sophos", "xg firewall", "sfos", "<firewallrule"))
