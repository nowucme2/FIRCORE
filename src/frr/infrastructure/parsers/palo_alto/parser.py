import re

from frr.domain.common_model import (
    AaaSettings,
    AddressObject,
    Certificate,
    CommonFirewallModel,
    FirewallVendor,
    Interface,
    LoggingSettings,
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    ParsedFirewallInventory,
    Route,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    VpnConfiguration,
    VpnCryptoSettings,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.generic import HeuristicParser
from frr.infrastructure.parsers.palo_alto.xml_config import (
    PanoramaHierarchyError,
    count_panos_xml_rules,
    is_panos_xml,
    parse_panos_xml,
    weakest_ike_version,
)

# ---------------------------------------------------------------------------
# PAN-OS ``set`` syntax
#
# A PAN-OS configuration in set format writes one attribute per line, keyed by
# the object name, under a scope prefix that may be omitted, ``shared``, a
# ``vsys``, or a Panorama ``device-group``/``template``.  Nothing here was read
# before: the class inherited the generic line parser, which understands none
# of it, so 137 of 163 reference configurations produced an empty model.
# ---------------------------------------------------------------------------

_SCOPE_SKIP = {"config", "devices"}


class PanosSetConfig:
    """Attributes accumulated per object from PAN-OS ``set`` statements."""

    def __init__(self) -> None:
        self.hostname: str | None = None
        self.addresses: dict[tuple[str, str], str] = {}
        self.address_groups: dict[tuple[str, str], list[str]] = {}
        self.services: dict[tuple[str, str], dict[str, str]] = {}
        self.service_groups: dict[tuple[str, str], list[str]] = {}
        self.zones: dict[tuple[str, str], list[str]] = {}
        self.interfaces: dict[str, dict[str, object]] = {}
        self.security_rules: dict[tuple[str, str], dict[str, object]] = {}
        #: Which of the three rule lists each rule was written in: ``pre``
        #: (``pre-rulebase``, pushed from Panorama ahead of local rules),
        #: ``local`` (``rulebase``) or ``post`` (``post-rulebase``).  The device
        #: evaluates them as one list in that order.
        self.rule_sections: dict[tuple[str, str], str] = {}
        #: Security rule keys in the order written, after any ``move`` lines.
        self.rule_order: list[tuple[str, str]] = []
        self.nat_rules: dict[tuple[str, str], dict[str, object]] = {}
        self.routes: dict[tuple[str, str], dict[str, str]] = {}
        self.vsys_names: set[str] = set()
        self.device_groups: set[str] = set()
        self.group_parents: dict[str, str] = {}
        self.nat_sections: dict[tuple[str, str], str] = {}
        self.template_configs: dict[str, list[str]] = {}

    def scopes_for(self, vsys: str) -> tuple[str, ...]:
        """A vsys sees its own objects and everything defined as shared."""
        lineage = [vsys]
        while lineage[-1] in self.group_parents:
            parent = self.group_parents[lineage[-1]]
            if parent in lineage:
                raise PanoramaHierarchyError(f"Cyclic Panorama device-group hierarchy at {parent!r}")
            if parent not in self.device_groups:
                raise PanoramaHierarchyError(f"Panorama parent device-group {parent!r} is missing from the export")
            lineage.append(parent)
        return tuple(dict.fromkeys([*lineage, "shared", ""]))


def _panos_values(text: str) -> list[str]:
    """Split a PAN-OS value, which may be a bracketed list or a quoted string."""
    text = text.strip()
    if text.startswith("["):
        text = text[1:]
        if text.endswith("]"):
            text = text[:-1]
    return [item.strip().strip('"').strip("'") for item in re.findall(r'"[^"]*"|\S+', text) if item.strip(" []")]


def flatten_panos_braces(config_text: str) -> str:
    """Rewrite PAN-OS curly-brace configuration as ``set`` statements.

    PAN-OS is exported in three shapes: ``set`` commands, XML, and the nested
    brace form that ``show config`` and RANCID collectors produce.  Only the
    first was handled, so a brace export was passed to the generic parser and
    read as nothing.  A leaf ``name value;`` becomes ``set <enclosing path>
    name value``, which the ``set`` reader already understands.
    """
    statements: list[str] = []
    path: list[str] = []
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        if line == "}":
            if path:
                path.pop()
            continue
        if line.endswith("{"):
            head = line[:-1].strip()
            if head:
                path.append(head)
            continue
        if line.endswith(";"):
            leaf = line[:-1].strip()
            if leaf:
                statements.append("set " + " ".join([*path, leaf]))
            continue
    return "\n".join(statements)


def _panos_statements(config_text: str, verb: str = "set"):
    """Yield ``(scope, tokens)`` for each ``verb`` line, scope prefixes removed.

    A statement may be written at device level, under ``shared``, under a
    ``vsys``, or under a Panorama ``device-group``/``template``.  Normalising
    the prefix away here means every extractor below matches one shape.
    """
    prefix = verb + " "
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or not line.lower().startswith(prefix):
            continue
        tokens = _panos_values(line[len(prefix):])
        scope = ""
        while tokens:
            head = tokens[0].lower()
            if head in _SCOPE_SKIP:
                tokens = tokens[2:] if head == "devices" else tokens[1:]
                continue
            if head == "shared":
                scope, tokens = "shared", tokens[1:]
                continue
            # ``set policy panorama pre-rulebase ...`` is policy pushed from
            # Panorama as a firewall shows it.  It was not recognised as a
            # prefix, so every Panorama pre- and post-rule was dropped.  It
            # applies across the device, which is what ``shared`` means here.
            if head == "policy" and len(tokens) > 1 and tokens[1].lower() == "panorama":
                scope, tokens = "shared", tokens[2:]
                continue
            if head in {"vsys", "device-group", "template", "template-stack"} and len(tokens) > 1:
                if head == "vsys":
                    scope = tokens[1]
                elif head == "device-group":
                    scope = "device-group:" + tokens[1]
                else:
                    # Template definitions are not global firewall settings.
                    # Their effective values depend on stack/device assignment.
                    tokens = []
                    break
                tokens = tokens[2:]
                continue
            break
        if tokens:
            yield scope, tokens


def parse_panos_set(config_text: str) -> PanosSetConfig:
    parsed = PanosSetConfig()
    for line in config_text.splitlines():
        template = re.match(r'^\s*set template ("[^"]+"|\S+) config (.+)$', line)
        if template:
            name = template.group(1).strip('"')
            parsed.template_configs.setdefault(name, []).append("set " + template.group(2))
        tokens = _panos_values(line.strip())
        if not tokens or tokens[0] != "set":
            continue
        for index, token in enumerate(tokens[:-1]):
            if token == "device-group":
                name = "device-group:" + tokens[index + 1]
                if "readonly" not in tokens[:index]:
                    parsed.device_groups.add(name)
                if "parent-dg" in tokens[index + 2:]:
                    offset = tokens.index("parent-dg", index + 2)
                    if len(tokens) > offset + 1 and tokens[offset + 1] != "shared":
                        parent = "device-group:" + tokens[offset + 1]
                        if name in parsed.group_parents and parsed.group_parents[name] != parent:
                            raise PanoramaHierarchyError(f"Conflicting Panorama parents for device-group {name!r}")
                        parsed.group_parents[name] = parent
                break
    for scope, tokens in _panos_statements(config_text):
        # ``set network shared-gateway sg1 zone Z network layer3 ethernet1/1``
        # scopes an ordinary statement under a shared gateway.
        if len(tokens) > 3 and tokens[0].lower() == "network" and tokens[1].lower() == "shared-gateway":
            tokens = tokens[3:]
        head = tokens[0].lower()
        rest = tokens[1:]
        if scope and scope not in {"shared", ""} and not scope.startswith("device-group:"):
            parsed.vsys_names.add(scope)

        if head == "deviceconfig" and len(tokens) >= 4 and tokens[1].lower() == "system" and tokens[2].lower() == "hostname":
            parsed.hostname = tokens[3]
        elif head == "address" and rest:
            name, attrs = rest[0], rest[1:]
            if attrs and attrs[0].lower() in {"ip-netmask", "ip-range", "fqdn", "ip-wildcard"}:
                parsed.addresses[(scope, name)] = " ".join(attrs[1:])
            else:
                parsed.addresses.setdefault((scope, name), "")
        elif head == "address-group" and rest:
            name, attrs = rest[0], rest[1:]
            members = parsed.address_groups.setdefault((scope, name), [])
            if attrs and attrs[0].lower() == "static":
                members.extend(item for item in attrs[1:] if item not in members)
            elif attrs and attrs[0].lower() == "dynamic":
                # A dynamic group resolves by tag at run time; its membership is
                # not derivable from the configuration alone.
                members.extend(["<dynamic: " + " ".join(attrs[1:]) + ">"] if attrs[1:] else [])
        elif head == "service" and rest:
            name, attrs = rest[0], rest[1:]
            entry = parsed.services.setdefault((scope, name), {})
            if len(attrs) >= 3 and attrs[0].lower() == "protocol":
                entry["protocol"] = attrs[1]
                if attrs[2].lower() == "port":
                    entry["port"] = " ".join(attrs[3:])
        elif head == "service-group" and rest:
            name, attrs = rest[0], rest[1:]
            members = parsed.service_groups.setdefault((scope, name), [])
            if attrs and attrs[0].lower() == "members":
                members.extend(item for item in attrs[1:] if item not in members)
        elif head == "zone" and rest:
            name, attrs = rest[0], rest[1:]
            members = parsed.zones.setdefault((scope, name), [])
            if len(attrs) >= 3 and attrs[0].lower() == "network":
                members.extend(item for item in attrs[2:] if item not in members)
        elif head == "network" and rest:
            _parse_panos_network(parsed, rest)
        elif head in _PANOS_RULEBASE_SECTIONS and len(rest) >= 3 and rest[1].lower() == "rules":
            # ``pre-rulebase`` and ``post-rulebase`` were not matched at all, so
            # a Panorama-managed export lost every rule pushed around the local
            # ones -- including, typically, the final deny.
            kind = rest[0].lower()
            name = rest[2]
            attrs = rest[3:]
            key = (scope, f"{head}:{name}")
            if kind == "security":
                if key not in parsed.security_rules:
                    parsed.rule_order.append(key)
                rule = parsed.security_rules.setdefault(key, {"_name": name})
                _merge_panos_rule(rule, attrs)
                parsed.rule_sections.setdefault(key, _PANOS_RULEBASE_SECTIONS[head])
            elif kind == "nat":
                _merge_panos_rule(parsed.nat_rules.setdefault(key, {"_name": name}), attrs)
                parsed.nat_sections.setdefault(key, _PANOS_RULEBASE_SECTIONS[head])
    _apply_panos_rule_edits(parsed, config_text)
    return parsed


def _security_rule_key(tokens: list[str]) -> tuple[str, list[str]] | None:
    """``(name, trailing tokens)`` for a ``[pre-|post-]rulebase security rules NAME ...`` statement."""
    if (
        len(tokens) >= 4
        and tokens[0].lower() in _PANOS_RULEBASE_SECTIONS
        and tokens[1].lower() == "security"
        and tokens[2].lower() == "rules"
    ):
        return tokens[3], tokens[4:]
    return None


def _apply_panos_rule_edits(parsed: PanosSetConfig, config_text: str) -> None:
    """Apply ``delete`` and ``move`` lines to the security rules.

    A configuration built from a session log, or a RANCID diff replayed in
    order, carries ``move rulebase security rules R3 top`` and
    ``delete ... rules R1 source addr1``.  Neither was read: a moved rule was
    evaluated where it was first written, and a deleted value was still
    matched on.  They are applied after every ``set`` line, which is correct
    for a file that states each rule once and then edits it.
    """
    for scope, tokens in _panos_statements(config_text, "delete"):
        found = _security_rule_key(tokens)
        if not found:
            continue
        name, attrs = found
        key = (scope, f"{tokens[0]}:{name}")
        if key not in parsed.security_rules:
            continue
        if not attrs:
            del parsed.security_rules[key]
            parsed.rule_sections.pop(key, None)
            parsed.rule_order.remove(key)
            continue
        field = attrs[0].lower()
        current = parsed.security_rules[key].get(field)
        if isinstance(current, list) and attrs[1:]:
            parsed.security_rules[key][field] = [item for item in current if item not in attrs[1:]]
        elif not attrs[1:]:
            parsed.security_rules[key].pop(field, None)

    order = parsed.rule_order
    for scope, tokens in _panos_statements(config_text, "move"):
        found = _security_rule_key(tokens)
        if not found:
            continue
        name, attrs = found
        key = (scope, f"{tokens[0]}:{name}")
        if key not in order or not attrs:
            continue
        where = attrs[0].lower()
        anchor = (scope, f"{tokens[0]}:{attrs[1]}") if len(attrs) > 1 else None
        if where not in {"top", "bottom", "before", "after"}:
            continue
        if where in {"before", "after"} and (anchor not in order or anchor == key):
            continue
        order.remove(key)
        # ``top`` and ``bottom`` are relative to the rule's own list in its own
        # scope: a device-level rule moved to the bottom does not drop below a
        # vsys's rules that happen to be written later in the file.
        section = parsed.rule_sections.get(key, "local")
        peers = [
            index
            for index, other in enumerate(order)
            if other[0] == scope and parsed.rule_sections.get(other, "local") == section
        ]
        if where == "top":
            order.insert(peers[0] if peers else 0, key)
        elif where == "bottom":
            order.insert(peers[-1] + 1 if peers else len(order), key)
        elif where == "before":
            order.insert(order.index(anchor), key)
        else:
            order.insert(order.index(anchor) + 1, key)


def _parse_panos_network(parsed: PanosSetConfig, tokens: list[str]) -> None:
    head = tokens[0].lower()
    if head == "interface" and len(tokens) >= 3:
        # ``set network interface ethernet ethernet1/1 layer3 ip 1.1.1.1/24``
        lowered_all = [item.lower() for item in tokens]
        name = tokens[2]
        parent = None
        if "units" in lowered_all and len(tokens) > lowered_all.index("units") + 1:
            # ``... ethernet1/2 layer3 units ethernet1/2.1 ip 1.2.1.3/24``
            # addresses the unit, not the physical port it hangs off.
            parent, name = name, tokens[lowered_all.index("units") + 1]
        entry = parsed.interfaces.setdefault(name, {"type": tokens[1].lower(), "addresses": []})
        if parent:
            entry["parent"] = parent
        if "layer3" in [item.lower() for item in tokens] and "ip" in [item.lower() for item in tokens]:
            index = [item.lower() for item in tokens].index("ip")
            for value in tokens[index + 1 :]:
                if value not in entry["addresses"]:
                    entry["addresses"].append(value)
        if "layer2" in [item.lower() for item in tokens]:
            entry["type"] = "layer2"
        if "units" in [item.lower() for item in tokens]:
            entry["type"] = "subinterface"
    elif head == "virtual-router" and len(tokens) >= 6 and tokens[2].lower() == "routing-table":
        # ``set network virtual-router VR routing-table ip static-route R destination X``
        if tokens[4].lower() != "static-route":
            return
        router, name = tokens[1], tokens[5]
        entry = parsed.routes.setdefault((router, name), {"interface": router})
        attrs = [item.lower() for item in tokens[6:]]
        if "destination" in attrs:
            entry["destination"] = tokens[6 + attrs.index("destination") + 1]
        if "ip-address" in attrs:
            entry["gateway"] = tokens[6 + attrs.index("ip-address") + 1]
        if "interface" in attrs:
            entry["interface"] = tokens[6 + attrs.index("interface") + 1]


#: The three rule lists, by the keyword that opens them.
_PANOS_RULEBASE_SECTIONS = {"pre-rulebase": "pre", "rulebase": "local", "post-rulebase": "post"}

#: Every action other than ``allow`` stops the session: ``drop`` silently,
#: ``reset-*`` with a TCP reset, ``deny`` by the application's default.  The
#: XML reader already folds them into ``deny``; the set reader kept ``drop``
#: and ``reset-both`` verbatim, which the deny-rule checks did not recognise.
_PANOS_ALLOW_ACTIONS = {"allow", "permit"}


def _panos_action(value: object) -> str:
    action = str(value or "allow").strip().lower()
    return "allow" if action in _PANOS_ALLOW_ACTIONS else "deny"


def _panos_set_applications(rule: dict) -> list[str]:
    """Applications and URL categories the rule names; empty means any.

    Matches the XML reader, so two rules that differ only by application are
    not read as one shadowing the other.
    """
    applications = [app for app in rule.get("application", []) if app.lower() != "any"]
    categories = [f"url-category:{name}" for name in rule.get("category", []) if name.lower() != "any"]
    return applications + categories


def _panos_set_translation(values: list[str]) -> str | None:
    """Keep translated values, without PAN-OS's translation path keywords."""
    if "translated-address" in values:
        return ", ".join(values[values.index("translated-address") + 1:]) or None
    if "interface" in values:
        index = values.index("interface")
        return values[index + 1] if len(values) > index + 1 else None
    return None


def panos_evaluation_order(sections: dict, keys) -> list:
    """``keys`` in the order the device evaluates them.

    PAN-OS evaluates one list: shared pre-rules, device-group pre-rules, the
    local rulebase, device-group post-rules, then shared post-rules.  Within a
    list, the order written.  Sorting by name, as before, put ``ALLOW-ANY``
    ahead of every rule that begins with a later letter, which made the
    shadowing and final-deny checks judge an order the device never uses.
    """
    keys = list(keys)

    def rank(item: tuple[int, tuple[str, str]]) -> tuple[int, int, int]:
        written, key = item
        section = sections.get(key, "local")
        shared = key[0] == "shared"
        if section == "pre":
            return (0, 0 if shared else 1, written)
        if section == "post":
            return (2, 1 if shared else 0, written)
        return (1, 0, written)

    return [key for _, key in sorted(enumerate(keys), key=rank)]


_PANOS_RULE_LISTS = {
    "from",
    "to",
    "source",
    "destination",
    "service",
    "application",
    "source-user",
    "category",
    "tag",
    "source-translation",
    "destination-translation",
}

_PANOS_RULE_SCALARS = {
    "action",
    "disabled",
    "description",
    "log-start",
    "log-end",
    "negate-source",
    "negate-destination",
    "rule-type",
    "schedule",
}

_PANOS_RULE_KEYS = _PANOS_RULE_LISTS | _PANOS_RULE_SCALARS


def _merge_panos_rule(rule: dict, attrs: list[str]) -> None:
    """Merge one ``set ... rules NAME ...`` line into the rule being built.

    PAN-OS writes one attribute per line, but a hand-written or condensed
    configuration puts several on one line:
    ``... source any destination DB service mysql action allow log-end yes``.
    Treating the first token as the key and everything after it as that key's
    values swallowed the remaining attributes, so such a rule had no service,
    no destination and no action.
    """
    key: str | None = None
    values: list[str] = []

    def flush() -> None:
        if not key:
            return
        if key in _PANOS_RULE_LISTS:
            current = rule.setdefault(key, [])
            current.extend(item for item in values if item not in current)
        elif values:
            rule[key] = " ".join(values)

    for token in attrs:
        lowered = token.lower()
        if lowered in _PANOS_RULE_KEYS:
            flush()
            key, values = lowered, []
            continue
        if key:
            values.append(token)
    flush()


class PaloAltoParser(HeuristicParser):
    plugin_name = "palo_alto"
    capabilities = {"vsys": True, "virtual_router": True, "security_policies": True}

    def __init__(self) -> None:
        # Detection previously required "set rulebase security", so a PAN-OS
        # export defining only addresses, zones or interfaces -- or a per-vsys
        # or Panorama export -- fell through to the generic parser and produced
        # an empty review. 137 of 163 reference configurations were missed.
        super().__init__(
            FirewallVendor.PALO_ALTO,
            (
                "pan-os",
                "palo alto",
                "set deviceconfig system",
                "set rulebase",
                "set device-group ",
                "set template ",
                "set network interface",
                "set network virtual-router",
                "set address-group",
                "set service-group",
                "<devices><entry",
                "devices localhost.localdomain",
                "rancid-content-type: paloalto",
                # The XML backup form carried none of the markers above, so
                # three real PAN-OS exports here were claimed by Check Point or
                # by nobody.  These tags are written by no other vendor.
                'urldb="paloaltonetworks"',
                "<deviceconfig>",
                "<rulebase>",
                "<vsys>",
                "<device-group>",
            ),
        )

    def can_parse(self, config_text: str) -> bool:
        if super().can_parse(config_text):
            return True
        # A brace export may carry no marker string at all; its shape is the
        # marker. Require two PAN-OS-specific blocks so a generic braced file
        # is not claimed.
        lowered = config_text.lower()
        blocks = ("deviceconfig {", "network {", "vsys {", "rulebase {", "address {", "zone {")
        return sum(block in lowered for block in blocks) >= 2

    #: ``set ... rulebase security rules NAME <attribute> ...``. PAN-OS emits
    #: one statement per attribute, so the entries are the distinct rule names.
    _PANOS_RULE = re.compile(r"\brulebase\s+security\s+rules\s+(\S+)", re.IGNORECASE)

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        if is_panos_xml(config_text):
            return count_panos_xml_rules(config_text)
        if "{" in config_text and not re.search(r"^\s*set\s", config_text, re.MULTILINE):
            config_text = flatten_panos_braces(config_text)
        # Count scoped entries, including equal names in different groups and
        # pre/post lists. A name-only count masked lost Panorama policy.
        names = {
            (scope, tokens[0], tokens[3])
            for scope, tokens in _panos_statements(config_text)
            if len(tokens) >= 4 and tokens[0] in _PANOS_RULEBASE_SECTIONS
            and tokens[1:3] == ["security", "rules"]
        }
        return len(names) or None

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        raw_hash = config_hash(config_text)
        xml_parsed = parse_panos_xml(config_text, raw_hash) if is_panos_xml(config_text) else None
        if xml_parsed is not None:
            _, contexts = xml_parsed
            primary = contexts[0]
            return ParsedFirewallInventory(
                vendor=self.vendor,
                raw_config_hash=raw_hash,
                device_name=primary.device_name,
                device_type=primary.device_type,
                os_name="PAN-OS",
                os_version=primary.os_version,
                contexts=contexts,
            )
        set_config = parse_panos_set(config_text)
        if not (set_config.addresses or set_config.security_rules or set_config.interfaces or set_config.zones):
            flattened = flatten_panos_braces(config_text)
            if flattened:
                set_config = parse_panos_set(flattened)
        if (set_config.addresses or set_config.security_rules or set_config.interfaces or set_config.zones
                or set_config.nat_rules or set_config.device_groups or set_config.template_configs):
            return self._inventory_from_set(config_text, set_config, raw_hash)
        hostname = self._hostname(config_text)
        version = self._version(config_text)
        vsys_names = self._vsys_names(config_text)
        if not vsys_names:
            model = super().parse(config_text)
            model.device_name = hostname or model.device_name
            model.device_type = "Palo Alto Networks Firewall"
            model.os_name = "PAN-OS"
            model.os_version = version
            model.context_name = hostname or model.context_name
            model.context_type = "device"
            model.routes = self._virtual_routes(config_text)
            self._apply_device_settings(model, config_text)
            return ParsedFirewallInventory(
                vendor=self.vendor,
                raw_config_hash=raw_hash,
                device_name=model.device_name,
                device_type=model.device_type,
                os_name=model.os_name,
                os_version=model.os_version,
                contexts=[model],
            )

        contexts: list[CommonFirewallModel] = []
        for vsys in vsys_names:
            scoped_lines = [
                line
                for line in config_text.splitlines()
                if f" vsys {vsys} " in f" {line} " or " shared " in f" {line} "
            ]
            body = "\n".join(scoped_lines) or config_text
            model = super().parse(body)
            model.raw_config_hash = raw_hash
            model.device_name = vsys
            model.device_type = "Palo Alto Networks Virtual System"
            model.os_name = "PAN-OS"
            model.os_version = version
            model.context_name = vsys
            model.context_type = "vsys"
            model.parent_device_name = hostname
            model.is_virtual = True
            model.system_settings.hostname = vsys
            model.routes = self._virtual_routes(config_text)
            self._apply_device_settings(model, config_text)
            contexts.append(model)
        return ParsedFirewallInventory(
            vendor=self.vendor,
            raw_config_hash=raw_hash,
            device_name=hostname,
            device_type="Palo Alto Networks Firewall",
            os_name="PAN-OS",
            os_version=version,
            contexts=contexts,
        )

    def _inventory_from_set(
        self, config_text: str, parsed: PanosSetConfig, raw_hash: str
    ) -> ParsedFirewallInventory:
        hostname = parsed.hostname or self._hostname(config_text)
        version = self._version(config_text)
        vsys_names = sorted(parsed.device_groups or parsed.vsys_names) or [""]
        contexts: list[CommonFirewallModel] = []
        for vsys in vsys_names:
            model = self._model_from_set(parsed, vsys, config_text, raw_hash)
            model.os_name = "PAN-OS"
            model.os_version = version
            if vsys.startswith("device-group:"):
                model.device_name = hostname
                model.device_type = "Palo Alto Networks Panorama"
                model.context_name = vsys.removeprefix("device-group:")
                model.context_type = "device-group"
                model.parent_device_name = hostname
                model.is_virtual = True
            elif vsys:
                model.device_name = hostname or vsys
                model.device_type = "Palo Alto Networks Virtual System"
                model.context_name = vsys
                model.context_type = "vsys"
                model.parent_device_name = hostname
                model.is_virtual = True
            else:
                model.device_name = hostname
                model.device_type = "Palo Alto Networks Firewall"
                model.context_name = hostname
                model.context_type = "device"
            model.system_settings.hostname = hostname or vsys or None
            self._apply_device_settings(model, config_text)
            contexts.append(model)
        # Templates are independent review targets. Their definitions must not
        # leak into a device-group or another template with the same names.
        for name, lines in parsed.template_configs.items():
            body = "\n".join(lines)
            template_inventory = self._inventory_from_set(body, parse_panos_set(body), raw_hash)
            for model in template_inventory.contexts:
                model.device_name = hostname
                model.device_type = "Palo Alto Networks Panorama Template"
                model.context_name = f"{name}/{model.context_name or 'device'}"
                model.context_type = "template"
                model.parent_device_name = hostname
                model.is_virtual = True
                contexts.append(model)
        return ParsedFirewallInventory(
            vendor=self.vendor,
            raw_config_hash=raw_hash,
            device_name=hostname,
            device_type="Palo Alto Networks Panorama" if parsed.device_groups or parsed.template_configs else "Palo Alto Networks Firewall",
            os_name="PAN-OS",
            os_version=version,
            contexts=contexts,
        )

    def _model_from_set(
        self, parsed: PanosSetConfig, vsys: str, config_text: str, raw_hash: str
    ) -> CommonFirewallModel:
        """Assemble one review target from the statements in scope for it.

        A vsys sees its own objects plus everything written as ``shared`` or at
        device level, which is how PAN-OS resolves a reference.
        """
        scopes = parsed.scopes_for(vsys)
        in_scope = lambda key: key[0] in scopes  # noqa: E731

        def resolved(*tables):
            result = {}
            for scope in reversed(scopes):
                for index, definitions in enumerate(tables):
                    for (owner, name), entry in definitions.items():
                        if owner == scope:
                            result[name] = (index, entry)
            return [
                {name: entry for name, (kind, entry) in result.items() if kind == index}
                for index in range(len(tables))
            ]

        def ordered_rules(sections, keys):
            if not vsys.startswith("device-group:"):
                return [key for key in panos_evaluation_order(sections, keys) if in_scope(key)]
            keys = [key for key in keys if in_scope(key)]
            def rank(key):
                section = sections.get(key, "local")
                depth = scopes.index(key[0])
                return ({"pre": 0, "local": 1, "post": 2}[section], -depth if section == "pre" else depth)
            return sorted(keys, key=rank)

        zone_of: dict[str, str] = {}
        zone_details: list[NetworkZone] = []
        for name, members in resolved(parsed.zones)[0].items():
            zone_details.append(NetworkZone(name=name, zone_type="layer3"))
            for member in members:
                zone_of[member] = name

        interfaces = [
            Interface(
                name=name,
                zone=zone_of.get(name),
                ip_address=(entry["addresses"] or [None])[0],
                network_prefixes=[value for value in entry["addresses"] if "/" in value],
                interface_type=str(entry.get("type") or "") or None,
                parent_interface=entry.get("parent"),
            )
            for name, entry in sorted(parsed.interfaces.items())
        ]

        addresses, address_groups = resolved(parsed.addresses, parsed.address_groups)
        services, service_groups = resolved(parsed.services, parsed.service_groups)
        address_objects = [
            AddressObject(name=name, value=value or name)
            for name, value in addresses.items()
        ]
        object_groups = [
            ObjectGroup(name=name, members=members)
            for name, members in address_groups.items()
        ] + [
            ObjectGroup(name=name, members=members)
            for name, members in service_groups.items()
        ]
        service_objects = [
            ServiceObject(
                name=name,
                protocol=(entry.get("protocol") or "unknown"),
                port=entry.get("port"),
            )
            for name, entry in services.items()
        ]

        policies: list[SecurityPolicy] = []
        ordered = ordered_rules(parsed.rule_sections, parsed.rule_order)
        for index, key in enumerate(ordered, start=1):
            rule = parsed.security_rules[key]
            name = rule["_name"]
            section = parsed.rule_sections.get(key, "local")
            keyword = {"pre": "pre-rulebase", "post": "post-rulebase"}.get(section, "rulebase")
            policies.append(
                SecurityPolicy(
                    id=f"{vsys or 'device'}-{key[0]}-{section}-{name}",
                    name=name,
                    source_zones=rule.get("from", []),
                    destination_zones=rule.get("to", []),
                    sources=rule.get("source", []),
                    destinations=rule.get("destination", []),
                    services=rule.get("service", []),
                    applications=_panos_set_applications(rule),
                    # ``source-user`` narrows the rule to authenticated users;
                    # ``any`` is the default and narrows nothing.
                    matched_identities=[
                        user for user in rule.get("source-user", []) if user.lower() != "any"
                    ],
                    action=_panos_action(rule.get("action")),
                    # PAN-OS logs at session end by default; a rule is only
                    # silent when it says so.
                    logging_enabled=(rule.get("log-end", "yes").lower() != "no")
                    or rule.get("log-start", "no").lower() == "yes",
                    disabled=(rule.get("disabled") or "no").lower() == "yes",
                    schedule=rule.get("schedule"),
                    # One name for all three lists: the device evaluates them
                    # as a single sequence, so shadowing and the final-deny
                    # check must see pre-, local and post-rules together.
                    rulebase_name=f"{vsys or 'device'}:security",
                    sequence=index,
                    raw=f"set {keyword} security rules {name}",
                    description=rule.get("description") or None,
                )
            )

        # NAT is first-match too, so the rules keep the order written rather
        # than the alphabetical order they were once listed in.
        nat_policies = [
            NatPolicy(
                id=f"nat-{index}",
                name=rule["_name"],
                source=", ".join(rule.get("source", [])) or None,
                destination=", ".join(rule.get("destination", [])) or None,
                translated_source=_panos_set_translation(rule.get("source-translation", [])),
                translated_destination=_panos_set_translation(rule.get("destination-translation", [])),
            )
            for index, (scope, name) in enumerate(ordered_rules(parsed.nat_sections, parsed.nat_rules), start=1)
            for rule in [parsed.nat_rules[(scope, name)]]
        ]

        routes = [
            Route(
                destination=entry.get("destination", ""),
                gateway=entry.get("gateway", ""),
                interface=entry.get("interface"),
            )
            for entry in parsed.routes.values()
            if entry.get("destination")
        ]

        return CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=raw_hash,
            interfaces=interfaces,
            zone_details=zone_details,
            zones=[zone.name for zone in zone_details],
            address_objects=address_objects,
            object_groups=object_groups,
            service_objects=service_objects,
            security_policies=policies,
            nat_policies=nat_policies,
            routes=routes,
            logging=LoggingSettings(
                enabled=any(policy.logging_enabled for policy in policies),
                destinations=["Per-rule log settings"] if policies else [],
            ),
        )

    def _vsys_names(self, config_text: str) -> list[str]:
        names = set(re.findall(r"\bvsys\s+(vsys[\w.-]+)", config_text, re.IGNORECASE))
        names.update(re.findall(r"devices\s+localhost\.localdomain\s+vsys\s+([^\s]+)", config_text, re.IGNORECASE))
        return sorted(names)

    def _virtual_routes(self, config_text: str) -> list[Route]:
        routes: list[Route] = []
        for match in re.finditer(
            r"virtual-router\s+(\S+).*?static-route\s+(\S+).*?destination\s+(\S+).*?nexthop\s+ip-address\s+(\S+)",
            config_text,
            re.IGNORECASE,
        ):
            routes.append(Route(destination=match.group(3), gateway=match.group(4), interface=match.group(1)))
        return routes[:50]

    def _apply_device_settings(self, model: CommonFirewallModel, config_text: str) -> None:
        model.management_services = self._management_services(config_text)
        model.management_access = self._management_access(config_text)
        model.ntp = self._ntp_settings(config_text)
        model.snmp = self._snmp_settings(config_text)
        model.aaa = self._aaa_settings(config_text)
        model.vpn_configuration = self._vpn_configuration(config_text)
        model.vpn_crypto = self._vpn_crypto(config_text)
        model.certificates = self._certificates(config_text)

    def _management_services(self, config_text: str) -> list[str]:
        services: set[str] = set()
        lowered = config_text.lower()
        if "permitted-ip" in lowered or "ssh" in lowered:
            services.add("ssh")
        if "https" in lowered or "ssl-tls-service-profile" in lowered:
            services.add("https")
        if re.search(r"\bhttp\b", lowered):
            services.add("http")
        if "snmp" in lowered:
            services.add("snmp")
        return sorted(services)

    def _management_access(self, config_text: str) -> ManagementAccess:
        sources = set(re.findall(r"\bpermitted-ip\s+(\S+)", config_text, re.IGNORECASE))
        sources.update(re.findall(r"\bpermitted-ip-address\s+(\S+)", config_text, re.IGNORECASE))
        return ManagementAccess(allowed_sources=sorted(source.strip('"') for source in sources))

    def _ntp_settings(self, config_text: str) -> NtpSettings:
        servers = set(re.findall(r"\bntp-servers?\s+(?:primary-ntp-server|secondary-ntp-server)\s+address\s+(\S+)", config_text, re.IGNORECASE))
        servers.update(re.findall(r"^set\s+.*\sntp-server\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE))
        return NtpSettings(
            enabled=bool(servers) or "ntp" in config_text.lower(),
            servers=sorted(server.strip('"') for server in servers),
            authentication_enabled="authentication-type" in config_text.lower() or "symmetric-key" in config_text.lower(),
        )

    def _snmp_settings(self, config_text: str) -> SnmpSettings:
        lowered = config_text.lower()
        versions: set[str] = set()
        if "snmpv3" in lowered or " snmp v3 " in f" {lowered} ":
            versions.add("v3")
        if "v2c" in lowered or "community" in lowered:
            versions.add("v2c")
        communities = set(re.findall(r"\bcommunity\s+(\S+)", config_text, re.IGNORECASE))
        views = set(re.findall(r"\bview\s+(\S+)", config_text, re.IGNORECASE))
        return SnmpSettings(
            enabled="snmp" in lowered,
            versions=sorted(versions),
            communities=sorted(item.strip('"') for item in communities),
            views=sorted(item.strip('"') for item in views),
        )

    def _aaa_settings(self, config_text: str) -> AaaSettings:
        radius = re.findall(r"\bradius(?:-server)?\s+(\S+)", config_text, re.IGNORECASE)
        tacacs = re.findall(r"\btacacs(?:\+|-server)?\s+(\S+)", config_text, re.IGNORECASE)
        methods = [
            line.strip()
            for line in config_text.splitlines()
            if any(token in line.lower() for token in ("authentication-profile", "radius", "tacacs"))
        ][:20]
        return AaaSettings(
            radius_servers=sorted({item.strip('"') for item in radius}),
            tacacs_servers=sorted({item.strip('"') for item in tacacs}),
            authentication_methods=methods,
        )

    def _vpn_configuration(self, config_text: str) -> list[VpnConfiguration]:
        names = set(re.findall(r"\btunnel\s+ipsec\s+(\S+)", config_text, re.IGNORECASE))
        peer_match = re.search(r"\bpeer-address\s+ip\s+(\S+)", config_text, re.IGNORECASE)
        peer = peer_match.group(1).strip('"') if peer_match else None
        return [
            VpnConfiguration(name=name.strip('"'), enabled=True, peer=peer)
            for name in sorted(names)
        ]

    def _vpn_crypto(self, config_text: str) -> VpnCryptoSettings:
        lowered = config_text.lower()
        if "{" in config_text and not re.search(r"^\s*set\s", config_text, re.MULTILINE):
            # A brace export states the version as ``version ikev2;`` under
            # ``protocol { }``; flattened, it reads as the set form does.
            lowered = flatten_panos_braces(config_text).lower()
        # ``... gateway GW protocol version ikev1`` states the version.  The
        # old test -- "ikev2" anywhere in the file -- matched the
        # ``protocol ikev2 dpd ...`` block PAN-OS writes on every gateway, so
        # an IKEv1-only gateway read as IKEv2.
        # A gateway that states no version but configures only one protocol
        # block is running that protocol.
        stated: dict[str, str] = {}
        blocks: dict[str, set[str]] = {}
        for gateway, keyword, value in re.findall(
            r"\bgateway\s+(\S+)\s+protocol\s+(version|ikev1|ikev2)\b\s*(\S*)", lowered
        ):
            if keyword == "version":
                stated[gateway] = value.strip('"')
            else:
                blocks.setdefault(gateway, set()).add(keyword)
        for gateway, kinds in blocks.items():
            if gateway not in stated and len(kinds) == 1:
                stated[gateway] = next(iter(kinds))
        return VpnCryptoSettings(
            ike_version=weakest_ike_version(stated.values()),
            phase1_encryption=self._first_crypto(lowered, ("aes-256-cbc", "aes-256", "aes-128-cbc", "aes-128", "3des")),
            phase1_hash=self._first_crypto(lowered, ("sha512", "sha384", "sha256", "sha1", "md5")),
            phase1_dh_group=self._first_match(lowered, r"\bgroup(\d+)\b|\bdh-group\s+(\d+)"),
            phase1_lifetime_seconds=self._first_int(lowered, r"\blifetime\s+seconds\s+(\d+)|\blifetime\s+(\d+)"),
            phase2_encryption=self._first_crypto(lowered, ("aes-256-cbc", "aes-256", "aes-128-cbc", "aes-128", "3des")),
            phase2_hash=self._first_crypto(lowered, ("sha512", "sha384", "sha256", "sha1", "md5")),
            phase2_dh_group=self._first_match(lowered, r"\bpfs\s+group(\d+)|\bdh-group\s+(\d+)"),
            pfs_enabled=False if "pfs no-pfs" in lowered or "no-pfs" in lowered else (True if " pfs " in f" {lowered} " else None),
            tls_min_version=self._first_match(lowered, r"\bmin-version\s+(\S+)"),
            split_tunnel_enabled=True if "split-tunnel yes" in lowered else (False if "split-tunnel no" in lowered else None),
        )

    def _certificates(self, config_text: str) -> list[Certificate]:
        certificates: list[Certificate] = []
        for match in re.finditer(r"\bcertificate\s+(\S+)", config_text, re.IGNORECASE):
            certificates.append(Certificate(name=match.group(1).strip('"')))
        return certificates[:50]

    def _first_crypto(self, text: str, candidates: tuple[str, ...]) -> str | None:
        for candidate in candidates:
            if candidate in text:
                return candidate.replace("-cbc", "").upper()
        return None

    def _first_match(self, text: str, pattern: str) -> str | None:
        match = re.search(pattern, text)
        if not match:
            return None
        return next((group for group in match.groups() if group), None)

    def _first_int(self, text: str, pattern: str) -> int | None:
        value = self._first_match(text, pattern)
        return int(value) if value else None

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"\bhostname\s+(\S+)", config_text, re.IGNORECASE)
        return match.group(1).strip('"') if match else None

    def _version(self, config_text: str) -> str | None:
        match = re.search(r"pan-os(?:\s+version)?\s+([\d.]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None
