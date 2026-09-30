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
from frr.infrastructure.parsers.generic import HeuristicParser


class CheckPointParser(HeuristicParser):
    plugin_name = "checkpoint"
    capabilities = {"policy_packages": True, "gateways": True}

    def __init__(self) -> None:
        super().__init__(
            FirewallVendor.CHECK_POINT,
            # "set hostname" is not Check Point-specific: FortiOS writes it
            # inside ``config system global``, so every FortiGate export whose
            # own markers were missed was claimed here and parsed as Gaia.
            (
                "checkpoint",
                "check point",
                "smartcenter",
                "fw ctl",
                "add access-rule",
                "set access-rule",
                "add host name",
                "gaia",
            ),
        )

    def parse(self, config_text: str) -> CommonFirewallModel:
        model = super().parse(config_text)
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        model.device_name = self._hostname(config_text) or model.device_name
        model.device_type = "Check Point Security Gateway"
        model.os_name = "Gaia"
        model.os_version = self._version(config_text)
        model.context_name = model.device_name
        model.context_type = "gateway"
        model.security_policies = [*model.security_policies, *self._access_rules(lines)]
        model.system_settings = self._system_settings(lines, model.system_settings)
        model.management_services = self._management_services(lines)
        model.management_access = self._management_access(lines)
        model.ntp = self._ntp_settings(lines)
        model.snmp = self._snmp_settings(lines)
        model.aaa = self._aaa_settings(lines)
        return model

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"^set\s+hostname\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip('"') if match else None

    def _version(self, config_text: str) -> str | None:
        match = re.search(r"\b(?:gaia|r8\d(?:\.\d+)?)\s+([\w.-]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        entries = sum(
            1
            for line in config_text.splitlines()
            if line.strip().lower().startswith(("add access-rule ", "set access-rule "))
        )
        return entries or None

    def _access_rules(self, lines: list[str]) -> list[SecurityPolicy]:
        rules: list[SecurityPolicy] = []
        for index, line in enumerate(lines, start=1):
            lowered = line.lower()
            if not lowered.startswith(("add access-rule ", "set access-rule ")):
                continue
            name = self._value_after(line, "name") or self._value_after(line, "rule-name") or f"Rule {index}"
            action = self._value_after(line, "action") or "drop"
            source = self._values_after(line, "source")
            destination = self._values_after(line, "destination")
            service = self._values_after(line, "service")
            rules.append(
                SecurityPolicy(
                    id=f"checkpoint-rule-{index}",
                    name=name,
                    sources=source,
                    destinations=destination,
                    services=[self._normalize_service(value) for value in service],
                    action="allow" if action.lower() in {"accept", "allow", "permit"} else "deny",
                    logging_enabled=any(token in lowered for token in (" track log", " track alert", " log true")),
                    disabled="enabled false" in lowered or "disabled true" in lowered,
                    raw=line,
                )
            )
        return rules

    def _system_settings(self, lines: list[str], existing: SystemSettings) -> SystemSettings:
        settings = existing
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set hostname "):
                settings.hostname = line.split()[-1].strip('"')
            if "banner" in lowered or "message" in lowered:
                settings.pre_login_banner = line
            if "idle-timeout" in lowered or "session-timeout" in lowered:
                numbers = re.findall(r"\d+", line)
                if numbers:
                    settings.admin_timeout_minutes = int(numbers[-1])
            if "password" in lowered and any(token in lowered for token in ("complexity", "minimum", "min")):
                settings.password_policy = line
        return settings

    def _management_services(self, lines: list[str]) -> list[str]:
        services: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if "ssh" in lowered and any(token in lowered for token in ("set ssh", "ssh server", "allowed-client")):
                services.add("ssh")
            if "web" in lowered or "https" in lowered:
                services.add("https")
            if "http" in lowered and "https" not in lowered:
                services.add("http")
            if "telnet" in lowered:
                services.add("telnet")
            if "snmp" in lowered:
                services.add("snmp")
        return sorted(services)

    def _management_access(self, lines: list[str]) -> ManagementAccess:
        sources: set[str] = set()
        for line in lines:
            match = re.search(r"\b(?:allowed-client|allowed-clients|trusted-client|client)\s+(\S+)", line, re.IGNORECASE)
            if match:
                sources.add(match.group(1).strip('"'))
        return ManagementAccess(allowed_sources=sorted(sources))

    def _ntp_settings(self, lines: list[str]) -> NtpSettings:
        servers: set[str] = set()
        auth_enabled = False
        for line in lines:
            lowered = line.lower()
            match = re.search(r"\bntp\s+(?:server|servers?)\s+(\S+)", line, re.IGNORECASE)
            if match:
                servers.add(match.group(1).strip('"'))
            if "ntp" in lowered and any(token in lowered for token in ("auth", "key", "trusted")):
                auth_enabled = True
        return NtpSettings(enabled=bool(servers), servers=sorted(servers), authentication_enabled=auth_enabled)

    def _snmp_settings(self, lines: list[str]) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        enabled = False
        for line in lines:
            lowered = line.lower()
            if "snmp" not in lowered:
                continue
            enabled = True
            if "v3" in lowered:
                versions.add("v3")
            if "community" in lowered:
                versions.add("v2c")
                value = self._value_after(line, "community")
                if value:
                    communities.add(value)
            view = self._value_after(line, "view")
            if view:
                views.add(view)
        return SnmpSettings(enabled=enabled, versions=sorted(versions), communities=sorted(communities), views=sorted(views))

    def _aaa_settings(self, lines: list[str]) -> AaaSettings:
        radius: set[str] = set()
        tacacs: set[str] = set()
        methods: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if "radius" in lowered:
                value = self._value_after(line, "server") or self._last_ip(line)
                if value:
                    radius.add(value)
                methods.add(line)
            if "tacacs" in lowered or "tacacs+" in lowered:
                value = self._value_after(line, "server") or self._last_ip(line)
                if value:
                    tacacs.add(value)
                methods.add(line)
        return AaaSettings(radius_servers=sorted(radius), tacacs_servers=sorted(tacacs), authentication_methods=sorted(methods))

    def _value_after(self, line: str, key: str) -> str | None:
        match = re.search(rf"\b{re.escape(key)}\s+\"([^\"]+)\"|\b{re.escape(key)}\s+(\S+)", line, re.IGNORECASE)
        if not match:
            return None
        return (match.group(1) or match.group(2)).strip('"')

    def _values_after(self, line: str, key: str) -> list[str]:
        value = self._value_after(line, key)
        if not value:
            return []
        return [item.strip('"') for item in re.split(r"[,\s]+", value) if item.strip('"')]

    def _normalize_service(self, value: str) -> str:
        aliases = {
            "http": "http",
            "https": "https",
            "ftp": "ftp",
            "telnet": "telnet",
            "tftp": "tftp",
            "rdp": "rdp",
            "ms-rdp": "rdp",
            "mysql": "mysql",
            "mssql": "mssql",
            "ms-sql": "ms-sql",
            "postgresql": "postgresql",
            "oracle": "oracle",
        }
        return aliases.get(value.lower(), value)

    def _last_ip(self, line: str) -> str | None:
        matches = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line)
        return matches[-1] if matches else None
