import re
from abc import ABC, abstractmethod
from hashlib import sha256

from frr.domain.common_model import CommonFirewallModel, FirewallVendor, ParsedFirewallInventory


class VendorParser(ABC):
    vendor: FirewallVendor
    plugin_name: str = "base"
    capabilities: dict[str, bool] = {}

    @abstractmethod
    def can_parse(self, config_text: str) -> bool:
        raise NotImplementedError

    def match_strength(self, config_text: str) -> int:
        """How strongly this parser claims ``config_text``; 0 means not at all.

        Selection used to take the first parser whose ``can_parse`` returned
        true, so a single stray word decided the vendor: four real Juniper SRX
        exports were parsed as FortiGate because an object inside them is
        named "fortigate", and each reviewed as a firewall with no rules, no
        interfaces and no routes.  Strength is the number of distinct
        indicators the file matches, so the parser with the most evidence wins
        and registration order only breaks ties.
        """
        if not self.can_parse(config_text):
            return 0
        indicators = getattr(self, "indicators", ()) or ()
        lowered = config_text.lower()
        return sum(1 for indicator in indicators if indicator in lowered) or 1

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        """Count the security-policy entries visible in the raw export.

        The review pipeline compares this with the number of policies the
        parser actually assembled.  A large gap means the export was
        structured in a way the parser does not handle, which must surface as
        a parse failure instead of a report that quietly contains no rule
        analysis.  Return ``None`` from a parser that cannot count cheaply;
        the integrity check is then skipped for that vendor.
        """
        return None

    @abstractmethod
    def parse(self, config_text: str) -> CommonFirewallModel:
        raise NotImplementedError

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        model = self.parse(config_text)
        return ParsedFirewallInventory(
            vendor=model.vendor,
            raw_config_hash=model.raw_config_hash,
            device_name=model.device_name or model.system_settings.hostname,
            device_type=model.device_type,
            os_name=model.os_name,
            os_version=model.os_version,
            contexts=[model],
        )


_PAGER_ARTIFACT = re.compile(r"--More--[\x08 ]*|\x08+")


def normalize_capture(config_text: str) -> str:
    """Remove terminal pager noise from a captured console session.

    A configuration collected through PuTTY or a similar client contains the
    pager's ``--More--`` prompt followed by the backspaces it uses to erase
    itself.  Those characters land in the middle of real configuration lines,
    so parsed values pick them up: one switch reported its RADIUS server as
    ``--More-- \x08\x08...aaa authorization network default group FSRadius``.
    Only the artefact is removed, never a line break, so line numbers still
    match the file the reviewer uploaded.
    """
    return _PAGER_ARTIFACT.sub("", config_text)


def config_hash(config_text: str) -> str:
    return sha256(config_text.encode("utf-8")).hexdigest()
