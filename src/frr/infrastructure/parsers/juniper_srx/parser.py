import re

from frr.domain.common_model import (
    AaaSettings,
    AddressObject,
    Certificate,
    CommonFirewallModel,
    FirewallVendor,
    Interface,
    LocalUser,
    LoggingSettings,
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    Route,
    ScheduleObject,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnConfiguration,
    VpnCryptoSettings,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.generic import HeuristicParser


def flatten_junos_braces(config_text: str) -> str:
    """Rewrite a Junos curly-brace configuration as ``set`` statements.

    Junos is exported either as ``set`` commands or as the nested brace form
    ``show configuration`` prints. Only the first was understood.

    A statement marked ``inactive:`` is written out as its ``set`` lines
    followed by a ``deactivate`` line, which is exactly what ``show
    configuration | display set`` prints for it.  Stripping the marker made a
    deactivated policy read as a live one, so the disabled-rule controls could
    never fire on a brace-form export.
    """
    statements: list[str] = []
    path: list[str] = []
    #: Depth at which a ``delete:`` block began; nothing inside it is config.
    deleted_at: int | None = None
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("/*"):
            continue
        # ``## SECRET-DATA`` trails the statement it annotates, so the line
        # ends in the comment rather than the semicolon and the password,
        # SNMP or RADIUS secret it carries was dropped.
        line = re.sub(r";\s*##.*$", ";", line)
        inactive = False
        deleted = False
        while True:
            prefix = re.match(r"^(inactive|protect|replace|delete):\s*", line)
            if not prefix:
                break
            inactive = inactive or prefix.group(1) == "inactive"
            deleted = deleted or prefix.group(1) == "delete"
            line = line[prefix.end() :]
        if line in {"}", "};"}:
            if path:
                path.pop()
            if deleted_at is not None and len(path) < deleted_at:
                deleted_at = None
            continue
        if line.endswith("{"):
            head = line[:-1].strip()
            if head:
                path.append(head)
                if deleted and deleted_at is None:
                    deleted_at = len(path)
                if inactive and deleted_at is None:
                    statements.append("deactivate " + " ".join(path))
            continue
        if line.endswith(";"):
            leaf = line[:-1].strip()
            if leaf and not deleted and deleted_at is None:
                statements.append("set " + " ".join([*path, leaf]))
                if inactive:
                    statements.append("deactivate " + " ".join([*path, leaf]))
    return "\n".join(statements)


_POLICY_DECLARATION = re.compile(
    r"^set\s+security\s+policies\s+(?:from-zone\s+(\S+)\s+to-zone\s+(\S+)\s+)?"
    r"(?:global\s+)?policy\s+(\S+)",
    re.IGNORECASE,
)


def _statement_tokens(line: str) -> tuple[str, ...]:
    return tuple(token.strip('"') for token in line.split())


def apply_junos_deactivation(config_text: str) -> tuple[str, set[tuple[str | None, str | None, str]]]:
    """Drop deactivated statements and name the security policies they disable.

    ``deactivate <path>`` keeps a statement in the configuration but tells
    Junos to ignore it, and the ``set`` lines it covers stay in the export.
    Reading them as live config reported deactivated syslog hosts, users and
    services as running, and a deactivated policy as one that passes traffic.

    A policy is the exception: it is kept and returned as disabled, because a
    disabled rule is itself a finding (``FRR-POLICY-004``) and what it would
    permit if switched back on is another (``FRR-POLICY-019``).  Deactivating
    only part of a policy, such as its ``then log``, drops that statement and
    leaves the rule live.
    """
    deactivated: set[tuple[str, ...]] = set()
    for raw in config_text.splitlines():
        tokens = _statement_tokens(raw.strip())
        if len(tokens) < 2:
            continue
        verb = tokens[0].lower()
        if verb == "deactivate":
            deactivated.add(tokens[1:])
        elif verb == "activate":
            deactivated.discard(tokens[1:])
    if not deactivated:
        return config_text, set()

    def covered(tokens: tuple[str, ...]) -> tuple[str, ...] | None:
        for length in range(1, len(tokens) + 1):
            if tokens[:length] in deactivated:
                return tokens[:length]
        return None

    kept: list[str] = []
    disabled: set[tuple[str | None, str | None, str]] = set()
    for raw in config_text.splitlines():
        line = raw.strip()
        tokens = _statement_tokens(line)
        if tokens and tokens[0].lower() in {"deactivate", "activate"}:
            continue
        if not tokens or tokens[0].lower() != "set":
            kept.append(raw)
            continue
        prefix = covered(tokens[1:])
        if prefix is None:
            kept.append(raw)
            continue
        match = _POLICY_DECLARATION.match(line)
        if match is None:
            continue
        # The tokens that name the rule: ``security policies [from-zone A
        # to-zone B | global] policy NAME``.  A deactivation at or above that
        # depth switches the whole rule off.
        rule_depth = len(_statement_tokens(match.group(0))) - 1
        if len(prefix) <= rule_depth:
            disabled.add((match.group(1), match.group(2), match.group(3).strip('"')))
            kept.append(raw)
    return "\n".join(kept), disabled


def count_junos_policies(config_text: str, pattern: re.Pattern[str] | None = None) -> int | None:
    """Distinct ``(from-zone, to-zone, policy)`` rules a Junos export declares.

    Used by the rulebase-integrity guard, including when another vendor's
    parser was chosen: four real SRX exports were claimed by the FortiGate
    parser and reviewed as firewalls with no rules at all, and nothing raised
    because no counter understood the brace form.
    """
    pattern = pattern or _POLICY_DECLARATION
    if not re.search(r"^\s*set\s", config_text, re.MULTILINE) and "{" in config_text:
        config_text = flatten_junos_braces(config_text)
    rules = {
        (match.group(1), match.group(2), match.group(3).strip('"'))
        for match in (pattern.match(line.strip()) for line in config_text.splitlines())
        if match
    }
    return len(rules) or None


class JuniperSrxParser(HeuristicParser):
    plugin_name = "juniper_srx"
    capabilities = {"logical_systems": True, "routing_instances": True, "security_policies": True}

    def __init__(self) -> None:
        # A Junos configuration carrying only interfaces or routing matched
        # none of the original three markers, so 277 of 339 reference
        # configurations fell through to the generic parser.
        super().__init__(
            FirewallVendor.JUNIPER_SRX,
            (
                "security policies",
                "junos",
                "set security",
                "set system host-name",
                "set interfaces ",
                "set routing-options",
                "set routing-instances",
                "set protocols bgp",
                "set firewall family",
                "rancid-content-type: juniper",
                # The brace form that ``show configuration`` prints was only
                # recognised through the word "junos", so a captured session
                # could be claimed by another vendor's parser on the strength
                # of one object name.  These appear in no other vendor's file.
                "## last commit:",
                "root-authentication {",
                "## secret-data",
                "routing-options {",
                "security-zone ",
                "from-zone ",
                "apply-groups ",
            ),
        )

    #: ``set security policies from-zone a to-zone b policy NAME match ...``.
    #: Junos writes one statement per attribute, so a single rule spans many
    #: lines.  A rule is identified by its zone pair *and* its name -- the same
    #: name is reused across pairs, and counting names alone reported 38 rules
    #: for a real SRX whose rulebase holds 124 across 29 zone pairs.
    _JUNOS_POLICY = re.compile(
        r"^set\s+security\s+policies\s+(?:from-zone\s+(\S+)\s+to-zone\s+(\S+)\s+)?"
        r"(?:global\s+)?policy\s+(\S+)",
        re.IGNORECASE,
    )

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        return count_junos_policies(config_text, self._JUNOS_POLICY)

    def parse(self, config_text: str) -> CommonFirewallModel:
        if not re.search(r"^\s*set\s", config_text, re.MULTILINE) and "{" in config_text:
            config_text = flatten_junos_braces(config_text)
        source_hash = config_hash(config_text)
        config_text, disabled_rules = apply_junos_deactivation(config_text)
        model = super().parse(config_text)
        model.raw_config_hash = source_hash
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        self._mark_disabled_policies(model, disabled_rules)
        self._apply_junos_inventory(model, lines)
        model.device_name = self._hostname(config_text) or model.device_name
        model.device_type = "Juniper SRX Firewall"
        model.os_name = "Junos"
        model.os_version = self._version(config_text)
        model.context_name = model.device_name
        model.context_type = "device"
        model.system_settings = self._system_settings(lines, model.system_settings)
        model.management_services = self._management_services(lines)
        model.management_access = self._management_access(lines)
        model.ntp = self._ntp_settings(lines)
        model.snmp = self._snmp_settings(lines)
        model.aaa = self._aaa_settings(lines)
        model.vpn_configuration = self._vpn_configuration(lines)
        model.vpn_crypto = self._vpn_crypto(lines)
        model.certificates = self._certificates(lines)
        model.local_users = self._local_users(lines)
        model.routes = self._routes(lines)
        model.nat_policies = self._nat_policies(lines)
        services, application_sets = self._applications(lines)
        model.service_objects = services
        if application_sets:
            model.object_groups = [*model.object_groups, *application_sets]
        model.schedules = self._schedulers(lines)
        self._attach_policy_schedulers(model, lines)
        model.logging = self._logging_settings(lines, model.logging)
        model.syslog.severities = self._syslog_severities(lines)
        model.snmp.v3_targets_without_privacy = self._snmp_v3_weak_targets(lines)
        model.management_access = self._loopback_filter_sources(lines, model.management_access)
        return model

    @staticmethod
    def _mark_disabled_policies(
        model: CommonFirewallModel, disabled: set[tuple[str | None, str | None, str]]
    ) -> None:
        if not disabled:
            return
        for policy in model.security_policies:
            key = (
                policy.source_zones[0] if policy.source_zones else None,
                policy.destination_zones[0] if policy.destination_zones else None,
                policy.name,
            )
            if key in disabled:
                policy.disabled = True

    #: ``set schedulers scheduler NAME start-date 2024-01-01.00:00 stop-date ...``
    #: and the per-day windows beside it.  ``class-of-service schedulers`` is
    #: queueing, not time, and is deliberately not matched.
    _SCHEDULER = re.compile(r"^set\s+schedulers\s+scheduler\s+(\S+)\s+(.*)$", re.IGNORECASE)
    _WEEKDAYS = ("daily", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")

    def _schedulers(self, lines: list[str]) -> list[ScheduleObject]:
        """Read the time windows a policy can be limited to.

        Schedules were read only for FortiGate and Sophos, so an SRX policy
        bound to a scheduler whose stop date has passed -- a rule that matches
        nothing yet reads as live access -- was never reported.  A scheduler
        with a stop date is recorded as one-time with its latest stop, since
        once that passes the policy is inactive whatever its daily hours say.
        """
        found: dict[str, dict] = {}
        for line in lines:
            match = self._SCHEDULER.match(line)
            if not match:
                continue
            name = match.group(1).strip('"')
            tokens = match.group(2).split()
            lowered = [token.lower() for token in tokens]
            entry = found.setdefault(name, {"start": [], "end": [], "days": []})
            start = self._token_after(tokens, lowered, "start-date")
            stop = self._token_after(tokens, lowered, "stop-date")
            if start:
                entry["start"].append(self._junos_stamp(start))
            if stop:
                entry["end"].append(self._junos_stamp(stop))
            if lowered and lowered[0] in self._WEEKDAYS and "exclude" not in lowered:
                if lowered[0] not in entry["days"]:
                    entry["days"].append(lowered[0])
        schedules: list[ScheduleObject] = []
        for name, entry in found.items():
            ends = [stamp for stamp in entry["end"] if stamp]
            if ends:
                starts = [stamp for stamp in entry["start"] if stamp]
                schedules.append(ScheduleObject(
                    name=name, kind="onetime", start=min(starts) if starts else None,
                    end=max(ends), days=entry["days"],
                ))
            else:
                schedules.append(ScheduleObject(name=name, kind="recurring", days=entry["days"]))
        return schedules

    @staticmethod
    def _junos_stamp(text: str) -> str | None:
        # Junos writes ``YYYY-MM-DD.hh:mm``; the model holds ``YYYY-MM-DD HH:MM``.
        match = re.match(r"(\d{4})-(\d{1,2})-(\d{1,2})(?:\.(\d{1,2}):(\d{2}))?", text.strip('"'))
        if not match:
            return None
        year, month, day, hour, minute = match.groups()
        return f"{year}-{int(month):02d}-{int(day):02d} {int(hour or 0):02d}:{minute or '00'}"

    def _attach_policy_schedulers(self, model: CommonFirewallModel, lines: list[str]) -> None:
        bound: dict[tuple[str | None, str | None, str], str] = {}
        for line in lines:
            match = self._JUNOS_POLICY.match(line)
            if not match:
                continue
            scheduler = re.search(r"\bscheduler-name\s+(\S+)", line[match.end():], re.IGNORECASE)
            if scheduler:
                bound[(match.group(1), match.group(2), match.group(3).strip('"'))] = scheduler.group(1).strip('"')
        if not bound:
            return
        for policy in model.security_policies:
            key = (
                policy.source_zones[0] if policy.source_zones else None,
                policy.destination_zones[0] if policy.destination_zones else None,
                policy.name,
            )
            if key in bound:
                policy.schedule = bound[key]

    def _logging_settings(self, lines: list[str], existing: LoggingSettings) -> LoggingSettings:
        """Where the device sends its logs off the box.

        ``set system syslog host`` matched none of the logging patterns the
        shared parser knows, so ``FRR-LOG-002`` reported every SRX as having no
        log destination.  The SRX's traffic-log streams (``security log stream
        NAME host``) are a second, separate destination.  Local files are not
        counted: like the FortiGate parser, the control asks whether records
        leave the device.
        """
        destinations: list[str] = []
        for line in lines:
            match = re.match(r"^set\s+system\s+syslog\s+host\s+(\S+)", line, re.IGNORECASE)
            if match:
                destinations.append(match.group(1).strip('"'))
                continue
            match = re.match(r"^set\s+security\s+log\s+stream\s+\S+\s+host\s+(\S+)", line, re.IGNORECASE)
            if match and match.group(1).lower() not in {"port", "routing-instance"}:
                destinations.append(match.group(1).strip('"'))
        if not destinations:
            return existing
        return existing.model_copy(update={
            "enabled": True,
            "destinations": sorted(dict.fromkeys(destinations)),
        })

    #: Junos severity names on the 0 (emergency) to 7 scale the checks use.
    #: ``any`` is every severity; ``none`` disables the facility and sets no level.
    _SYSLOG_LEVELS = {
        "emergency": 0, "alert": 1, "critical": 2, "error": 3,
        "warning": 4, "notice": 5, "info": 6, "any": 7,
    }
    _SYSLOG_FACILITIES = frozenset({
        "any", "authorization", "change-log", "conflict-log", "daemon", "dfc", "external",
        "firewall", "ftp", "interactive-commands", "kernel", "ntp", "pfe", "security", "user",
    })

    def _syslog_severities(self, lines: list[str]) -> dict[str, int]:
        """Severity each remote host and log file keeps, for ``FRR-LOG-003``.

        A destination lists a level per facility; the most permissive one is
        recorded, because authentication and configuration events reach the
        destination if any facility carrying them is kept at that level.
        ``user *`` terminal notification is not recorded: it is a message to
        whoever is logged in, not a record, and the factory default of ``any
        emergency`` would raise the control on nearly every SRX.
        """
        severities: dict[str, int] = {}
        pattern = re.compile(r"^set\s+system\s+syslog\s+(host|file)\s+(\S+)\s+(\S+)\s+(\S+)\s*$", re.IGNORECASE)
        for line in lines:
            match = pattern.match(line)
            if not match:
                continue
            kind, name, facility, level = (value.strip('"').lower() for value in match.groups())
            if facility not in self._SYSLOG_FACILITIES or level not in self._SYSLOG_LEVELS:
                continue
            key = f"{kind} {name}"
            severities[key] = max(severities.get(key, -1), self._SYSLOG_LEVELS[level])
        return severities

    def _snmp_v3_weak_targets(self, lines: list[str]) -> list[str]:
        """v3 notification targets whose parameters are below ``privacy``.

        ``target-parameters NAME parameters security-level`` takes ``none``,
        ``authentication`` or ``privacy``; a ``target-address`` names the
        manager and the parameters it is sent with.
        """
        levels: dict[str, str] = {}
        target_params: dict[str, str] = {}
        target_hosts: dict[str, str] = {}
        for line in lines:
            match = re.match(
                r"^set\s+snmp\s+v3\s+target-parameters\s+(\S+)\s+parameters\s+security-level\s+(\S+)",
                line, re.IGNORECASE,
            )
            if match:
                levels[match.group(1).strip('"')] = match.group(2).lower()
                continue
            match = re.match(r"^set\s+snmp\s+v3\s+target-address\s+(\S+)\s+(address|target-parameters)\s+(\S+)",
                             line, re.IGNORECASE)
            if match:
                store = target_hosts if match.group(2).lower() == "address" else target_params
                store[match.group(1).strip('"')] = match.group(3).strip('"')
        weak: set[str] = set()
        referenced: set[str] = set()
        for target, params in target_params.items():
            referenced.add(params)
            level = levels.get(params)
            if level and level != "privacy":
                weak.add(f"{target_hosts.get(target, target)} ({level})")
        for params, level in levels.items():
            if params not in referenced and level != "privacy":
                weak.add(f"target-parameters {params} ({level})")
        return sorted(weak)

    #: Destination ports that make a loopback-filter term an administrative one.
    _MANAGEMENT_PORTS = frozenset({"ssh", "22", "telnet", "23", "http", "80", "https", "443", "netconf", "830"})

    def _loopback_filter_sources(self, lines: list[str], existing: ManagementAccess) -> ManagementAccess:
        """Sources the routing-engine filter on ``lo0`` admits to management.

        Junos restricts who may administer the device with a firewall filter
        applied as input on the loopback, not with a per-service access list,
        so no administrative source was ever extracted and ``FRR-MGMT-008`` --
        a host list with a whole range beside it -- could not be assessed.  A
        term counts when it accepts traffic to a management port, or accepts
        TCP with no port at all; a term with no source condition admits
        anyone and is recorded as ``any``.
        """
        applied: set[str] = set()
        prefix_lists: dict[str, list[str]] = {}
        for line in lines:
            match = re.match(
                r"^set\s+interfaces\s+lo0\s+unit\s+\S+\s+family\s+inet6?\s+filter\s+(?:input|input-list)\s+(.+)$",
                line, re.IGNORECASE,
            )
            if match:
                applied.update(token.strip('"[]') for token in match.group(1).split() if token.strip('"[]'))
                continue
            match = re.match(r"^set\s+policy-options\s+prefix-list\s+(\S+)\s+(\S+)\s*$", line, re.IGNORECASE)
            if match and re.match(r"^[0-9a-fA-F:.]+(?:/\d+)?$", match.group(2)):
                prefix_lists.setdefault(match.group(1).strip('"'), []).append(match.group(2))
        if not applied:
            return existing
        terms: dict[tuple[str, str], dict] = {}
        term_pattern = re.compile(
            r"^set\s+firewall\s+(?:family\s+\S+\s+)?filter\s+(\S+)\s+term\s+(\S+)\s+(from|then)\s+(.*)$",
            re.IGNORECASE,
        )
        for line in lines:
            match = term_pattern.match(line)
            if not match or match.group(1).strip('"') not in applied:
                continue
            term = terms.setdefault(
                (match.group(1), match.group(2)),
                {"sources": [], "ports": [], "protocols": [], "accept": False},
            )
            tokens = [token.strip('"[]') for token in match.group(4).split() if token.strip('"[]')]
            if not tokens:
                continue
            keyword, values = tokens[0].lower(), tokens[1:]
            if match.group(3).lower() == "then":
                term["accept"] = term["accept"] or keyword == "accept"
                continue
            if "except" in [value.lower() for value in values]:
                continue
            if keyword in {"source-address", "address"}:
                term["sources"].extend(values)
            elif keyword in {"source-prefix-list", "prefix-list"}:
                for name in values:
                    term["sources"].extend(prefix_lists.get(name, [f"prefix-list {name}"]))
            elif keyword in {"destination-port", "port"}:
                term["ports"].extend(value.lower() for value in values)
            elif keyword == "protocol":
                term["protocols"].extend(value.lower() for value in values)
        sources = set(existing.allowed_sources)
        for term in terms.values():
            if not term["accept"]:
                continue
            if term["ports"]:
                if not self._MANAGEMENT_PORTS.intersection(term["ports"]):
                    continue
            elif term["protocols"] and "tcp" not in term["protocols"]:
                continue
            if not term["sources"]:
                sources.add("any")
                continue
            for source in term["sources"]:
                if "/" not in source and "." in source:
                    source = f"{source}/32"
                sources.add(source)
        subnets = sorted({
            source for source in sources
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}/(\d{1,2})$", source) and int(source.rsplit("/", 1)[1]) < 32
        })
        return existing.model_copy(update={"allowed_sources": sorted(sources), "subnet_sources": subnets})

    def _apply_junos_inventory(self, model: CommonFirewallModel, lines: list[str]) -> None:
        """Read the objects a Junos ``set`` configuration defines.

        Interfaces, security zones and the address book were not read at all,
        so a rule naming a zone or an address-book entry had no resolvable
        scope and every interface-based control had nothing to assess.
        """
        interfaces: dict[str, Interface] = {}
        zone_of: dict[str, str] = {}
        zones: dict[str, NetworkZone] = {}
        addresses: dict[str, str] = {}

        for line in lines:
            tokens = line.split()
            if len(tokens) < 3 or tokens[0].lower() != "set":
                continue
            section = tokens[1].lower()

            if section == "interfaces" and len(tokens) >= 3:
                # ``set interfaces ge-0/0/1 unit 10 family inet address 10.0.0.1/24``
                name = tokens[2]
                unit = tokens[4] if len(tokens) > 4 and tokens[3].lower() == "unit" else None
                full = f"{name}.{unit}" if unit else name
                entry = interfaces.setdefault(
                    full,
                    Interface(name=full, parent_interface=name if unit else None),
                )
                lowered = [item.lower() for item in tokens]
                if "address" in lowered:
                    value = tokens[lowered.index("address") + 1] if lowered.index("address") + 1 < len(tokens) else None
                    if value and value not in entry.network_prefixes:
                        entry.network_prefixes.append(value)
                        entry.ip_address = entry.ip_address or value
                if "vlan-id" in lowered:
                    raw = tokens[lowered.index("vlan-id") + 1] if lowered.index("vlan-id") + 1 < len(tokens) else ""
                    if raw.isdigit():
                        entry.vlan_id = int(raw)
                if "disable" in lowered:
                    entry.enabled = False
                continue

            if section == "security" and len(tokens) >= 5 and tokens[2].lower() == "zones":
                # ``set security zones security-zone trust interfaces ge-0/0/0.0``
                if tokens[3].lower() != "security-zone":
                    continue
                zone_name = tokens[4]
                zones.setdefault(zone_name, NetworkZone(name=zone_name, zone_type="security-zone"))
                if len(tokens) >= 7 and tokens[5].lower() == "interfaces":
                    zone_of[tokens[6]] = zone_name
                # A zone may carry its own address book rather than the global
                # one, and only the global form was read, so a policy naming a
                # zone-scoped entry resolved to nothing.
                elif len(tokens) >= 7 and tokens[5].lower() == "address-book":
                    self._read_address_book(tokens[6:], addresses)
                continue

            if section == "security" and len(tokens) >= 7 and tokens[2].lower() == "address-book":
                # ``set security address-book global address ADDR1 2.2.2.2/32``
                self._read_address_book(tokens[3:], addresses)

        for full, interface in interfaces.items():
            interface.zone = zone_of.get(full)
        if interfaces:
            model.interfaces = list(interfaces.values())
        if zones:
            model.zone_details = list(zones.values())
            model.zones = sorted(zones)
        if addresses:
            model.address_objects = [
                AddressObject(name=name, value=value or name) for name, value in sorted(addresses.items())
            ]

    @staticmethod
    def _read_address_book(tokens: list[str], addresses: dict[str, str]) -> None:
        """Record an ``address`` entry, ignoring ``address-set`` membership.

        ``address-set NAME address MEMBER`` names a group and a member it
        already defines elsewhere; treating its member as a definition
        invented an address object with no value.
        """
        lowered = [item.lower() for item in tokens]
        if "address-set" in lowered:
            return
        if "address" not in lowered:
            return
        index = lowered.index("address")
        if index + 2 < len(tokens):
            addresses[tokens[index + 1].strip('"')] = tokens[index + 2].strip('"')
        elif index + 1 < len(tokens):
            addresses.setdefault(tokens[index + 1].strip('"'), "")

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"^set\s+system\s+host-name\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip('"') if match else None

    def _version(self, config_text: str) -> str | None:
        # A real export states the release as ``set version 21.4R3-S4.9``; only
        # the literal word "junos" was recognised, so the version was unknown
        # on every device that writes the standard statement and the
        # version-based checks had nothing to assess.
        match = re.search(r"^set\s+version\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        if match:
            return match.group(1).rstrip(";").strip('"')
        match = re.search(r"\bjunos\s+([\w.-]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None

    #: ``set routing-options static route 10.0.0.0/8 next-hop 10.1.1.1``, and
    #: the same statement under ``routing-instances <name>``.
    _STATIC_ROUTE = re.compile(
        r"^set\s+(?:routing-instances\s+\S+\s+)?routing-options\s+(?:rib\s+\S+\s+)?"
        r"static\s+route\s+(\S+)\s+(.*)$",
        re.IGNORECASE,
    )

    #: Modular-crypt identifiers to the model's hash names.  ``$1$`` is
    #: MD5-crypt -- the algorithm Cisco calls type 5 -- and was recorded as the
    #: bare token "1", which no check recognised.
    _CRYPT_NAMES = {"1": "md5", "5": "sha256", "6": "sha512"}
    _REMOTE_METHODS = frozenset({"radius", "tacplus", "ldaps"})

    def _local_users(self, lines: list[str]) -> list[LocalUser]:
        """``set system login user NAME class|authentication|uid``.

        Local accounts were not read at all, so the four real SRX exports here
        -- nine accounts on two of them, seven on the other two -- published no
        account inventory and every account-based control had nothing to assess.
        """
        users: dict[str, LocalUser] = {}
        for line in lines:
            match = re.match(r"^set\s+system\s+login\s+user\s+(\S+)\s+(\S+)(?:\s+(.*))?$", line, re.IGNORECASE)
            if not match:
                continue
            name = match.group(1).strip('"')
            attribute = match.group(2).lower()
            value = (match.group(3) or "").strip()
            user = users.setdefault(name, LocalUser(name=name))
            if attribute == "class":
                user.privilege = value.strip('"') or None
            elif attribute == "authentication":
                user.password_set = True
                if value.lower().startswith(("ssh-", "load-key-file")):
                    # A public key is a credential whatever else the export
                    # scrubbed; it does not make a password one way or the other.
                    if user.password_hash_type is None:
                        user.authentication = "key"
                else:
                    # Junos writes the hash inline and marks it ## SECRET-DATA;
                    # an export that carries it is an exported credential.
                    user.credentials_exported = "$" in value
                    identifier = value.split("$")[1] if value.count("$") > 1 else None
                    user.password_hash_type = (
                        self._CRYPT_NAMES.get(identifier, identifier) if identifier else user.password_hash_type
                    )
                    user.authentication = "local"
        # ``authentication-order [ radius password ]`` sends every login to the
        # directory first.  An account with no local secret -- the usual
        # template for remote users -- then authenticates remotely, and reading
        # it as local reported it as a passwordless account (FRR-AUTH-003).
        methods: list[str] = []
        for line in lines:
            match = re.match(r"^set\s+system\s+authentication-order\s+(.+)$", line, re.IGNORECASE)
            if match:
                methods.extend(token.strip('"[]').lower() for token in match.group(1).split() if token.strip('"[]'))
        if self._REMOTE_METHODS.intersection(methods):
            for user in users.values():
                if not user.password_set:
                    user.authentication = "remote"
        return list(users.values())

    def _routes(self, lines: list[str]) -> list[Route]:
        """Read the static routing table.

        Junos routing was not read at all, so two real SRX firewalls carrying
        183 and 264 static routes each published an empty route table and every
        route-based check had nothing to assess.  One destination spans several
        statements (next-hop, preference, qualified-next-hop), so they merge by
        destination the way the policies do.
        """
        routes: dict[str, Route] = {}
        for line in lines:
            match = self._STATIC_ROUTE.match(line)
            if not match:
                continue
            destination = match.group(1).strip('"')
            tokens = match.group(2).split()
            lowered = [token.lower() for token in tokens]
            gateway = None
            for keyword in ("next-hop", "qualified-next-hop", "next-table"):
                if keyword in lowered:
                    index = lowered.index(keyword) + 1
                    if index < len(tokens):
                        gateway = tokens[index].strip('"')
                        break
            if gateway is None and {"discard", "reject"} & set(lowered):
                gateway = "discard" if "discard" in lowered else "reject"
            entry = routes.get(destination)
            if entry is None:
                routes[destination] = Route(destination=destination, gateway=gateway)
            elif entry.gateway is None:
                entry.gateway = gateway
        return list(routes.values())

    def _nat_policies(self, lines: list[str]) -> list[NatPolicy]:
        """Read source, destination and static NAT rules.

        Translation was invisible: a real SRX pair carries 2 and 32 NAT rules
        and the model held none, so nothing could report what the device
        translates or reconcile a rule against the address it presents.
        """
        rules: dict[str, NatPolicy] = {}
        pattern = re.compile(
            r"^set\s+security\s+nat\s+(source|destination|static)\s+rule-set\s+(\S+)\s+rule\s+(\S+)\s+(.*)$",
            re.IGNORECASE,
        )
        for line in lines:
            match = pattern.match(line)
            if not match:
                continue
            kind, rule_set, name = (value.strip('"') for value in match.group(1, 2, 3))
            tokens = match.group(4).split()
            lowered = [token.lower() for token in tokens]
            key = f"{kind}:{rule_set}:{name}"
            entry = rules.setdefault(
                key, NatPolicy(id=key, name=name, linked_policy_name=rule_set)
            )
            value = self._token_after(tokens, lowered, "source-address")
            if value:
                entry.source = value
            value = self._token_after(tokens, lowered, "destination-address")
            if value:
                entry.destination = value
            if "then" in lowered:
                translated = (
                    self._token_after(tokens, lowered, "pool")
                    or self._token_after(tokens, lowered, "prefix")
                    or ("interface" if "interface" in lowered else None)
                    or ("off" if "off" in lowered else None)
                )
                if translated and kind == "destination":
                    entry.translated_destination = translated
                elif translated:
                    entry.translated_source = translated
        return list(rules.values())

    def _applications(self, lines: list[str]) -> tuple[list[ServiceObject], list[ObjectGroup]]:
        """Read custom applications and application sets.

        A policy naming ``TCP_8443`` or an application set resolved to nothing,
        so no check could tell what ports a rule actually opens.  Two real SRX
        firewalls define 249 and 550 of these.
        """
        services: dict[str, ServiceObject] = {}
        sets: dict[str, ObjectGroup] = {}
        application = re.compile(r"^set\s+applications\s+application\s+(\S+)\s+(.*)$", re.IGNORECASE)
        application_set = re.compile(
            r"^set\s+applications\s+application-set\s+(\S+)\s+(?:application|application-set)\s+(\S+)",
            re.IGNORECASE,
        )
        for line in lines:
            member = application_set.match(line)
            if member:
                group = sets.setdefault(member.group(1).strip('"'), ObjectGroup(name=member.group(1).strip('"')))
                value = member.group(2).strip('"')
                if value not in group.members:
                    group.members.append(value)
                continue
            match = application.match(line)
            if not match:
                continue
            name = match.group(1).strip('"')
            tokens = match.group(2).split()
            lowered = [token.lower() for token in tokens]
            entry = services.setdefault(name, ServiceObject(name=name, protocol="unknown"))
            protocol = self._token_after(tokens, lowered, "protocol")
            if protocol:
                entry.protocol = protocol.lower()
            port = self._token_after(tokens, lowered, "destination-port")
            if port:
                entry.port = port
        return list(services.values()), list(sets.values())

    @staticmethod
    def _token_after(tokens: list[str], lowered: list[str], key: str) -> str | None:
        if key not in lowered:
            return None
        index = lowered.index(key) + 1
        return tokens[index].strip('"') if index < len(tokens) else None

    def _system_settings(self, lines: list[str], existing: SystemSettings) -> SystemSettings:
        settings = existing
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set system host-name "):
                settings.hostname = line.split()[-1].strip('"')
            if "login message" in lowered or "login announcement" in lowered:
                settings.pre_login_banner = line
            if "idle-timeout" in lowered:
                numbers = re.findall(r"\d+", line)
                if numbers:
                    settings.admin_timeout_minutes = int(numbers[-1])
            if "password" in lowered and any(token in lowered for token in ("minimum-length", "change-type", "format")):
                settings.password_policy = line
        return settings

    #: ``set system services <name>`` -> the service name the checks use.
    #: Junos enables a service by declaring it, so the statement's presence is
    #: the setting.  Only ssh/http/https/telnet were recognised, so FTP --
    #: enabled on both real SRX firewalls in the supplied audit -- along with
    #: finger, the BSD r-services and the cleartext XML API went unreported.
    _JUNOS_SERVICES = {
        "ssh": "ssh",
        "telnet": "telnet",
        "ftp": "ftp",
        "finger": "finger",
        "rlogin": "rlogin",
        "rsh": "rsh",
        "tftp-server": "tftp",
        "xnm-clear-text": "xnm-clear-text",
        "netconf": "netconf",
        "dhcp": "dhcp",
    }

    def _management_services(self, lines: list[str]) -> list[str]:
        services: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set system services web-management https"):
                services.add("https")
                continue
            if lowered.startswith("set system services web-management http"):
                services.add("http")
                continue
            if lowered.startswith("set system services "):
                keyword = lowered.split()[3] if len(lowered.split()) > 3 else ""
                name = self._JUNOS_SERVICES.get(keyword)
                if name:
                    services.add(name)
                continue
            if lowered.startswith("set snmp "):
                services.add("snmp")
        return sorted(services)

    def _management_access(self, lines: list[str]) -> ManagementAccess:
        sources: set[str] = set()
        for line in lines:
            match = re.search(r"\ballowed-address\s+(\S+)", line, re.IGNORECASE)
            if match:
                sources.add(match.group(1).strip('"'))
        return ManagementAccess(allowed_sources=sorted(sources))

    def _ntp_settings(self, lines: list[str]) -> NtpSettings:
        servers: set[str] = set()
        auth_enabled = False
        for line in lines:
            lowered = line.lower()
            match = re.search(r"set\s+system\s+ntp\s+server\s+(\S+)", line, re.IGNORECASE)
            if match:
                servers.add(match.group(1).strip('"'))
            if "set system ntp" in lowered and any(token in lowered for token in ("key", "trusted-key", "authentication")):
                auth_enabled = True
        return NtpSettings(enabled=bool(servers), servers=sorted(servers), authentication_enabled=auth_enabled)

    def _snmp_settings(self, lines: list[str]) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        access_lists: set[str] = set()
        enabled = False
        for line in lines:
            lowered = line.lower()
            if not lowered.startswith("set snmp "):
                continue
            enabled = True
            if " v3 " in f" {lowered} " or "usm" in lowered:
                versions.add("v3")
            if " community " in lowered:
                versions.add("v2c")
                match = re.search(r"\bcommunity\s+(\S+)", line, re.IGNORECASE)
                if match:
                    communities.add(match.group(1).strip('"'))
            view_match = re.search(r"\bview\s+(\S+)", line, re.IGNORECASE)
            if view_match:
                views.add(view_match.group(1).strip('"'))
            if "clients" in lowered or "routing-instance-access" in lowered:
                access_lists.add(line)
        return SnmpSettings(
            enabled=enabled,
            versions=sorted(versions),
            communities=sorted(communities),
            views=sorted(views),
            access_lists=sorted(access_lists),
        )

    def _aaa_settings(self, lines: list[str]) -> AaaSettings:
        radius: set[str] = set()
        tacacs: set[str] = set()
        methods: set[str] = set()
        for line in lines:
            lowered = line.lower()
            radius_match = re.search(r"set\s+system\s+radius-server\s+(\S+)", line, re.IGNORECASE)
            tacacs_match = re.search(r"set\s+system\s+tacplus-server\s+(\S+)", line, re.IGNORECASE)
            if radius_match:
                radius.add(radius_match.group(1).strip('"'))
            if tacacs_match:
                tacacs.add(tacacs_match.group(1).strip('"'))
            if "set system authentication-order" in lowered:
                methods.add(line)
        return AaaSettings(
            radius_servers=sorted(radius),
            tacacs_servers=sorted(tacacs),
            authentication_methods=sorted(methods),
        )

    def _vpn_configuration(self, lines: list[str]) -> list[VpnConfiguration]:
        """One entry per ``security ipsec vpn``, with the peer of its own gateway.

        Every tunnel was given the alphabetically first gateway address on the
        device, so on a multi-site SRX all tunnels but one named the wrong
        peer.  A tunnel reaches its peer through ``ike gateway NAME``, and a
        gateway is either a fixed ``address`` or a ``dynamic`` identity for
        dial-up peers.
        """
        vpn_gateway: dict[str, str | None] = {}
        gateway_peer: dict[str, str] = {}
        for line in lines:
            match = re.match(r"^set\s+security\s+ipsec\s+vpn\s+(\S+)(?:\s+(.*))?$", line, re.IGNORECASE)
            if match:
                name = match.group(1).strip('"')
                vpn_gateway.setdefault(name, None)
                gateway = re.match(r"ike\s+gateway\s+(\S+)", match.group(2) or "", re.IGNORECASE)
                if gateway:
                    vpn_gateway[name] = gateway.group(1).strip('"')
                continue
            match = re.match(r"^set\s+security\s+ike\s+gateway\s+(\S+)\s+(address|dynamic)\s+(.*)$", line, re.IGNORECASE)
            if match:
                gateway, kind = match.group(1).strip('"'), match.group(2).lower()
                value = match.group(3).split()
                if kind == "address" and value:
                    gateway_peer.setdefault(gateway, value[0].strip('"[]') or value[-1].strip('"[]'))
                elif kind == "dynamic" and gateway not in gateway_peer:
                    gateway_peer[gateway] = "dynamic " + " ".join(token.strip('"') for token in value)
        # A tunnel whose ``ike gateway`` line is absent from the export can
        # still only belong to the device's gateway when there is just one.
        only_peer = next(iter(gateway_peer.values())) if len(gateway_peer) == 1 else None
        return [
            VpnConfiguration(name=name, enabled=True, peer=gateway_peer.get(gateway) if gateway else only_peer)
            for name, gateway in sorted(vpn_gateway.items())
        ]

    #: Weakest first, so a proposal set holding a weak entry reports it:
    #: the responder offers every proposal, and the weakest is what an
    #: attacker gets to choose.
    _ENCRYPTION_ORDER = (("des-cbc", "DES"), ("3des", "3DES"), ("aes-128", "AES-128"),
                         ("aes-192", "AES-192"), ("aes-256", "AES-256"))
    _HASH_ORDER = (("md5", "MD5"), ("sha1", "SHA1"), ("sha-256", "SHA-256"),
                   ("sha-384", "SHA-384"), ("sha-512", "SHA-512"))

    def _vpn_crypto(self, lines: list[str]) -> VpnCryptoSettings:
        """IKE (phase 1) and IPsec (phase 2) crypto, each read from its own section.

        Both phases were read from the whole configuration as one string, so
        phase 2 reported the IKE algorithm, and a word like ``md5`` anywhere --
        an OSPF or RADIUS key -- was taken for VPN integrity.  The strongest
        algorithm present was reported, which hid a weak proposal beside it.
        """
        ike = [line.lower() for line in lines if re.match(r"^set\s+security\s+ike\s", line, re.IGNORECASE)]
        ipsec = [line.lower() for line in lines if re.match(r"^set\s+security\s+ipsec\s", line, re.IGNORECASE)]
        ike_text = "\n".join(ike)
        ipsec_text = "\n".join(ipsec)

        def weakest(section: list[str], keyword: str, order: tuple[tuple[str, str], ...]) -> str | None:
            values = [
                match.group(1)
                for line in section
                if (match := re.search(rf"\b{keyword}\s+(\S+)", line))
            ]
            for token, label in order:
                if any(re.search(rf"(?:^|[^0-9a-z]){re.escape(token)}", value) for value in values):
                    return label
            return None

        # Junos negotiates IKEv1 unless a gateway says ``version v2-only``, so
        # one gateway left at the default is an IKEv1 responder.
        gateways = set(re.findall(r"^set security ike gateway (\S+)", ike_text, re.MULTILINE))
        v2_only = set(re.findall(r"^set security ike gateway (\S+) version v2-only", ike_text, re.MULTILINE))
        ike_version = ("ikev1" if gateways - v2_only else "ikev2") if gateways else None
        # An IPsec policy without ``perfect-forward-secrecy`` negotiates without it.
        ipsec_policies = set(re.findall(r"^set security ipsec policy (\S+)", ipsec_text, re.MULTILINE))
        with_pfs = set(re.findall(
            r"^set security ipsec policy (\S+) (?:perfect-forward-secrecy|pfs) keys", ipsec_text, re.MULTILINE
        ))
        pfs_enabled = (not (ipsec_policies - with_pfs)) if ipsec_policies else None
        return VpnCryptoSettings(
            ike_version=ike_version,
            phase1_encryption=weakest(ike, "encryption-algorithm", self._ENCRYPTION_ORDER),
            phase1_hash=weakest(ike, "authentication-algorithm", self._HASH_ORDER),
            phase1_dh_group=self._weakest_group(re.findall(r"\bdh-group\s+group(\d+)", ike_text)),
            phase1_lifetime_seconds=self._largest_int(re.findall(r"\blifetime-seconds\s+(\d+)", ike_text)),
            phase2_encryption=weakest(ipsec, "encryption-algorithm", self._ENCRYPTION_ORDER),
            phase2_hash=weakest(ipsec, "authentication-algorithm", self._HASH_ORDER),
            phase2_dh_group=self._weakest_group(re.findall(r"\b(?:perfect-forward-secrecy|pfs)\s+keys\s+group(\d+)", ipsec_text)),
            pfs_enabled=pfs_enabled,
        )

    #: DH groups from weakest up, as RFC 8247 ranks them.
    _DH_STRENGTH = ("1", "2", "5", "22", "23", "24", "14", "15", "16", "19", "20", "21")

    def _weakest_group(self, groups: list[str]) -> str | None:
        for group in self._DH_STRENGTH:
            if group in groups:
                return group
        return groups[0] if groups else None

    @staticmethod
    def _largest_int(values: list[str]) -> int | None:
        return max((int(value) for value in values), default=None)

    def _certificates(self, lines: list[str]) -> list[Certificate]:
        certificates: list[Certificate] = []
        for line in lines:
            local_match = re.search(r"set\s+security\s+certificates\s+local\s+(\S+)", line, re.IGNORECASE)
            if local_match:
                certificates.append(Certificate(name=local_match.group(1).strip('"')))
                continue
            match = re.search(r"\b(local-certificate|certificate)\s+(\S+)", line, re.IGNORECASE)
            if match:
                certificates.append(Certificate(name=match.group(2).strip('"')))
        return certificates[:50]

    def _first_crypto(self, text: str, candidates: tuple[str, ...]) -> str | None:
        for candidate in candidates:
            if candidate in text:
                return candidate.upper()
        return None

    def _first_match(self, text: str, pattern: str) -> str | None:
        match = re.search(pattern, text)
        return match.group(1) if match else None

    def _first_int(self, text: str, pattern: str) -> int | None:
        value = self._first_match(text, pattern)
        return int(value) if value else None
