import re
import xml.etree.ElementTree as ET

from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
    ParsedFirewallInventory,
    SecurityPolicy,
)
from frr.infrastructure.parsers.arista_eos.parser import AristaEosParser
from frr.infrastructure.parsers.aruba.parser import ArubaSwitchParser
from frr.infrastructure.parsers.base import VendorParser, normalize_capture
from frr.infrastructure.parsers.checkpoint.parser import CheckPointParser
from frr.infrastructure.parsers.cisco_asa.parser import CiscoAsaParser
from frr.infrastructure.parsers.cisco_ios.parser import CiscoIosParser
from frr.infrastructure.parsers.fortinet.parser import FortinetParser
from frr.infrastructure.parsers.generic import HeuristicParser
from frr.infrastructure.parsers.ha_detection import attach_high_availability
from frr.infrastructure.parsers.hardening import attach_hardening
from frr.infrastructure.parsers.huawei_vrp.parser import HuaweiVrpParser
from frr.infrastructure.parsers.juniper_junos.parser import JuniperJunosParser
from frr.infrastructure.parsers.juniper_srx.parser import JuniperSrxParser, count_junos_policies
from frr.infrastructure.parsers.palo_alto.parser import PaloAltoParser
from frr.infrastructure.parsers.password_policy_text import attach_password_policy
from frr.infrastructure.parsers.pf.parser import (  # noqa: F401  (OpenSourceFirewallParser is re-exported)
    OpenSourceFirewallParser,
    opnsense_parser,
    pfsense_parser,
)
from frr.infrastructure.parsers.segment_enrichment import enrich_segments
from frr.infrastructure.parsers.sonicwall.parser import SonicWallParser
from frr.infrastructure.parsers.sophos.parser import SophosParser


class CiscoFirepowerParser(HeuristicParser):
    def parse(self, config_text: str) -> CommonFirewallModel:
        model = super().parse(config_text)
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        model.device_type = "Cisco Secure Firewall / Firepower"
        model.os_name = "Cisco Firepower Threat Defense"
        model.security_policies = [*model.security_policies, *self._access_rules(lines)]
        return model

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        entries = sum(
            1
            for line in config_text.splitlines()
            if line.strip().lower().startswith(("access-control-rule ", "ftd access-rule "))
        )
        return entries or None

    def _access_rules(self, lines: list[str]) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        for index, line in enumerate(lines, start=1):
            lowered = line.lower()
            if not lowered.startswith(("access-control-rule ", "ftd access-rule ")):
                continue
            name = self._value_after(line, "name") or f"Rule {index}"
            service = self._value_after(line, "service") or self._value_after(line, "port") or "any"
            source = self._value_after(line, "source") or "any"
            destination = self._value_after(line, "destination") or "any"
            action = self._value_after(line, "action") or "block"
            policies.append(
                SecurityPolicy(
                    id=f"ftd-rule-{index}",
                    name=name,
                    sources=[source],
                    destinations=[destination],
                    services=[service],
                    action="allow" if action.lower() in {"allow", "trust", "permit"} else "deny",
                    logging_enabled=" log" in lowered or "logging true" in lowered,
                    disabled="disabled" in lowered,
                    raw=line,
                )
            )
        return policies

    def _value_after(self, line: str, key: str) -> str | None:
        match = re.search(rf"\b{re.escape(key)}\s+\"([^\"]+)\"|\b{re.escape(key)}\s+(\S+)", line, re.IGNORECASE)
        if not match:
            return None
        return (match.group(1) or match.group(2)).strip('"')


class ParserRegistry:
    def __init__(self, parsers: list[VendorParser] | None = None) -> None:
        self.parsers = parsers or default_parsers()

    def parse(self, config_text: str) -> CommonFirewallModel:
        return self.parse_inventory(config_text).primary

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        config_text = normalize_capture(config_text)
        parser = self.select_parser(config_text)
        inventory = enrich_segments(parser.parse_inventory(config_text), config_text)
        inventory = attach_high_availability(inventory, config_text)
        inventory = attach_password_policy(inventory, config_text)
        return attach_hardening(inventory, config_text)

    def select_parser(self, config_text: str) -> VendorParser:
        """Return the parser that will handle ``config_text``.

        Exposed so the review pipeline can ask the same parser how many policy
        entries the raw export contains without re-deriving vendor detection.
        """
        lowered = config_text.lower()
        if config_text.lstrip().startswith("<") and "<firewallrule" in lowered:
            return SophosParser()
        if config_text.lstrip().startswith("<") and "<pfsense" in lowered:
            return pfsense_parser()
        if config_text.lstrip().startswith("<") and "<opnsense" in lowered:
            return opnsense_parser()
        best: VendorParser | None = None
        best_strength = 0
        for parser in self.parsers:
            strength = parser.match_strength(config_text)
            if strength > best_strength:
                best, best_strength = parser, strength
        return best or HeuristicParser(FirewallVendor.UNKNOWN, ())

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        """How many rule entries the raw export visibly contains.

        The chosen parser answers first.  When it cannot count -- including
        when the wrong parser was chosen, which is exactly the case the
        integrity check exists to catch -- a vendor-agnostic scan of the raw
        text answers instead.

        Without the fallback the guard asked the misdetected parser and was
        told "nothing to count": the two real PAN-OS XML exports here carry 530
        and 127 security rules, were claimed by another vendor's parser, and
        reviewed as 13 and 12 findings with a single *low* note that no
        filtering rules were read.  A report that quietly omits a 530-rule
        rulebase reads to a client as a firewall with nothing wrong with it,
        which is the most damaging failure this tool can have.
        """
        counted = self.select_parser(config_text).count_raw_policy_entries(config_text)
        if counted:
            return counted
        return self._structural_policy_entries(config_text)

    @staticmethod
    def _structural_policy_entries(config_text: str) -> int | None:
        """Rule entries visible from the file's structure alone.

        Deliberately narrow: it recognises only shapes that unambiguously
        declare a security rulebase, so a config this scan does not understand
        yields ``None`` and the integrity check stays silent rather than
        raising on a file that genuinely has no rules.
        """
        if not config_text.lstrip().startswith("<"):
            # Junos, in either the brace or the ``set`` form.  A rule is a
            # zone pair plus a name; nothing else in a configuration writes
            # ``security policies ... policy <name>``.
            return count_junos_policies(config_text)
        try:
            root = ET.fromstring(config_text)
        except ET.ParseError:
            return None
        # PAN-OS: <rulebase><security><rules><entry name="..."/>, and the same
        # shape under pre-rulebase/post-rulebase in a Panorama export.
        entries = 0
        for security in root.iter("security"):
            for rules in security.iter("rules"):
                entries += sum(1 for child in rules if child.tag == "entry")
        return entries or None


def default_parsers() -> list[VendorParser]:
    return [
        FortinetParser(),
        CiscoIosParser(),
        CiscoAsaParser(),
        CiscoFirepowerParser(FirewallVendor.CISCO_FIREPOWER, ("firepower", "ftd version", "access-control-rule", "ftd access-rule")),
        PaloAltoParser(),
        CheckPointParser(),
        JuniperSrxParser(),
        SophosParser(),
        SonicWallParser(),
        pfsense_parser(),
        opnsense_parser(),
        # Switch and router platforms (2026-12-10).  Each claims a file only
        # on markers no firewall export carries, with a strength above the
        # Cisco IOS and Junos SRX parsers whose generic markers it shares.
        AristaEosParser(),
        HuaweiVrpParser(),
        ArubaSwitchParser(),
        JuniperJunosParser(),
    ]
