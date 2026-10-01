import re

from frr.domain.common_model import (
    AaaSettings,
    CommonFirewallModel,
    FirewallVendor,
    ManagementAccess,
    NtpSettings,
    SecurityPolicy,
    SnmpSettings,
    SystemSettings,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.generic import HeuristicParser
from frr.infrastructure.parsers.sonicwall.cli_config import (
    build_model as build_cli_model,
)
from frr.infrastructure.parsers.sonicwall.cli_config import (
    looks_like_cli,
)
from frr.infrastructure.parsers.sonicwall.exp_config import (
    build_model,
    decode_exp,
    looks_like_exp,
)


class SonicWallParser(HeuristicParser):
    plugin_name = "sonicwall"
    capabilities = {"security_policies": True, "zones": True}

    def __init__(self) -> None:
        super().__init__(FirewallVendor.SONICWALL, ("sonicwall", "sonicos", "access-rule from"))

    def can_parse(self, config_text: str) -> bool:
        return looks_like_exp(config_text) or looks_like_cli(config_text) or super().can_parse(config_text)

    def match_strength(self, config_text: str) -> int:
        # A ``.exp`` is base64, so it matches no keyword at all; recognising the
        # envelope is the strongest possible claim on the file.
        if looks_like_exp(config_text):
            return 100
        # The SonicOSX CLI export names itself on its first line.
        if looks_like_cli(config_text):
            return 100
        return super().match_strength(config_text)

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        settings = decode_exp(config_text) if looks_like_exp(config_text) else None
        if settings is None:
            return self._cli_policy_entries(config_text)
        count = sum(1 for key in settings if key.startswith("policyName_"))
        return count or None

    def parse(self, config_text: str) -> CommonFirewallModel:
        settings = decode_exp(config_text) if looks_like_exp(config_text) else None
        if settings is not None:
            return build_model(settings, config_hash(config_text))
        if looks_like_cli(config_text):
            return build_cli_model(config_text, config_hash(config_text))
        model = super().parse(config_text)
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        model.device_name = self._hostname(config_text) or model.device_name
        model.device_type = "SonicWall SonicOS Firewall"
        model.os_name = "SonicOS"
        model.os_version = self._version(config_text)
        model.context_name = model.device_name
        model.context_type = "device"
        model.security_policies = [*model.security_policies, *self._access_rules(lines)]
        model.system_settings = self._system_settings(lines, model.system_settings)
        model.management_services = self._management_services(lines)
        model.management_access = self._management_access(lines)
        model.ntp = self._ntp_settings(lines)
        model.snmp = self._snmp_settings(lines)
        model.aaa = self._aaa_settings(lines)
        return model

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"^hostname\s+(\S+)|^set\s+hostname\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        if not match:
            return None
        return next(group for group in match.groups() if group).strip('"')

    def _version(self, config_text: str) -> str | None:
        match = re.search(r"sonicos\s+([\w.-]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None

    def _cli_policy_entries(self, config_text: str) -> int | None:
        entries = sum(
            1
            for line in config_text.splitlines()
            if line.strip().lower().startswith(("access-rule ", "access rule "))
        )
        return entries or None

    def _access_rules(self, lines: list[str]) -> list[SecurityPolicy]:
        rules: list[SecurityPolicy] = []
        for index, line in enumerate(lines, start=1):
            lowered = line.lower()
            if not lowered.startswith(("access-rule ", "access rule ")):
                continue
            name = self._value_after(line, "name") or f"Rule {index}"
            service = self._value_after(line, "service") or self._value_after(line, "port") or "any"
            source = self._value_after(line, "source") or self._value_after(line, "from") or "any"
            destination = self._value_after(line, "destination") or self._value_after(line, "to") or "any"
            action = self._value_after(line, "action") or ("allow" if " allow" in lowered else "deny")
            rules.append(
                SecurityPolicy(
                    id=f"sonicwall-rule-{index}",
                    name=name,
                    sources=[source],
                    destinations=[destination],
                    services=[service],
                    action="allow" if action.lower() in {"allow", "permit", "accept"} else "deny",
                    logging_enabled=" log" in lowered or "logging enable" in lowered,
                    disabled="disabled" in lowered,
                    raw=line,
                )
            )
        return rules

    def _system_settings(self, lines: list[str], existing: SystemSettings) -> SystemSettings:
        settings = existing
        for line in lines:
            lowered = line.lower()
            if lowered.startswith(("hostname ", "set hostname ")):
                settings.hostname = line.split()[-1].strip('"')
            if "login banner" in lowered or "pre-login banner" in lowered:
                settings.pre_login_banner = line
            if "admin timeout" in lowered or "inactivity-timeout" in lowered:
                numbers = re.findall(r"\d+", line)
                if numbers:
                    settings.admin_timeout_minutes = int(numbers[-1])
        return settings

    def _management_services(self, lines: list[str]) -> list[str]:
        services: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if lowered.startswith(("access-rule ", "access rule ")):
                continue
            for service in ("ssh", "https", "http", "telnet", "snmp"):
                if re.search(rf"\b{service}\b", lowered) and any(token in lowered for token in ("management", "admin", "service", "enable")):
                    services.add(service)
        return sorted(services)

    def _management_access(self, lines: list[str]) -> ManagementAccess:
        sources = set()
        for line in lines:
            match = re.search(r"\b(?:trusted|allowed|management)\s+(?:host|client|source)\s+(\S+)", line, re.IGNORECASE)
            if match:
                sources.add(match.group(1).strip('"'))
        return ManagementAccess(allowed_sources=sorted(sources))

    def _ntp_settings(self, lines: list[str]) -> NtpSettings:
        servers = set()
        for line in lines:
            match = re.search(r"\bntp\s+server\s+(\S+)", line, re.IGNORECASE)
            if match:
                servers.add(match.group(1).strip('"'))
        return NtpSettings(enabled=bool(servers), servers=sorted(servers), authentication_enabled=any("ntp" in line.lower() and "auth" in line.lower() for line in lines))

    def _snmp_settings(self, lines: list[str]) -> SnmpSettings:
        enabled = any("snmp" in line.lower() for line in lines)
        communities = set()
        versions = set()
        for line in lines:
            lowered = line.lower()
            if "snmp" not in lowered:
                continue
            if "v3" in lowered:
                versions.add("v3")
            if "community" in lowered:
                versions.add("v2c")
                value = self._value_after(line, "community")
                if value:
                    communities.add(value)
        return SnmpSettings(enabled=enabled, versions=sorted(versions), communities=sorted(communities))

    def _aaa_settings(self, lines: list[str]) -> AaaSettings:
        radius = {self._last_ip(line) for line in lines if "radius" in line.lower()}
        tacacs = {self._last_ip(line) for line in lines if "tacacs" in line.lower()}
        radius.discard(None)
        tacacs.discard(None)
        return AaaSettings(radius_servers=sorted(radius), tacacs_servers=sorted(tacacs), authentication_methods=sorted(radius | tacacs))

    def _value_after(self, line: str, key: str) -> str | None:
        match = re.search(rf"\b{re.escape(key)}\s+\"([^\"]+)\"|\b{re.escape(key)}\s+(\S+)", line, re.IGNORECASE)
        if not match:
            return None
        return (match.group(1) or match.group(2)).strip('"')

    def _last_ip(self, line: str) -> str | None:
        matches = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line)
        return matches[-1] if matches else None
