"""Device settings read the same way on the ASA, FTD and IOS families.

The shared line reader in ``generic.py`` reads these settings by keyword
alone, which is wrong for Cisco syntax in ways that change findings: the
admin timeout was the last number on any line containing "timeout"
(``exec-timeout 30 0`` read as 0), every ``ssh``/``http`` statement's second
word became a management source (``ssh timeout 5`` added "timeout"), and the
IKE proposal was guessed from words found anywhere in the file.  Each reader
here understands the command it reads and returns ``None`` or an empty value
where the export does not state the setting.
"""

import ipaddress
import math
import re

from frr.domain.common_model import ScheduleObject, VpnConfiguration, VpnCryptoSettings

# --------------------------------------------------------------------------
# Administrative idle timeout
# --------------------------------------------------------------------------

#: ``exec-timeout <minutes> [<seconds>]`` on an IOS ``line``; NX-OS writes the
#: minutes only.  ``exec-timeout 0 0`` (or ``0``) means never.
_EXEC_TIMEOUT = re.compile(r"^\s*exec-timeout\s+(\d+)(?:\s+(\d+))?\s*$", re.IGNORECASE)
#: ASA ``ssh timeout 5``, ``telnet timeout 5``, ``console timeout 0`` (0 is
#: never) and the ASDM ``http server idle-timeout 20``.  All in minutes.
_ASA_TIMEOUT = re.compile(
    r"^\s*(?:(?:ssh|telnet|console)\s+timeout|http\s+server\s+idle-timeout)\s+(\d+)\s*$",
    re.IGNORECASE,
)


def admin_timeout(config_text: str) -> tuple[int | None, bool | None]:
    """The longest idle timeout an administrative session gets, and whether
    any session is never logged out.

    The longest value is the exposure: a ten-minute vty and a thirty-minute
    console leave an unattended console open for thirty.  ``0`` minutes with
    ``False`` means every stated timeout is "never"; ``(None, None)`` means
    the export states no timeout at all.
    """
    minutes: list[int] = []
    never = False
    for raw in config_text.splitlines():
        exec_timeout = _EXEC_TIMEOUT.match(raw)
        if exec_timeout:
            whole = int(exec_timeout.group(1))
            seconds = int(exec_timeout.group(2) or 0)
            if whole == 0 and seconds == 0:
                never = True
            else:
                minutes.append(math.ceil(whole + seconds / 60))
            continue
        asa = _ASA_TIMEOUT.match(raw)
        if asa:
            value = int(asa.group(1))
            if value == 0:
                never = True
            else:
                minutes.append(value)
    if not minutes and not never:
        return None, None
    return (max(minutes) if minutes else 0), (False if never else None)


# --------------------------------------------------------------------------
# Management sources
# --------------------------------------------------------------------------

_ASA_MANAGEMENT_LINE = re.compile(r"^(ssh|http|telnet)\s+(\S+)(?:\s+(\S+))?\s+(\S+)\s*$", re.IGNORECASE)


def asa_management_sources(config_text: str) -> tuple[set[str], list[str]]:
    """``ssh|http|telnet <address> <mask> <ifname>`` as CIDR sources.

    Returns the second words the shared reader takes from every ``ssh``,
    ``http`` and ``telnet`` statement -- which it records as sources whether
    they are addresses or not -- and the sources those statements really
    state.  Keeping only the address dropped the mask, so a ``/24`` and a
    single host read the same and the subnet-versus-host control could not
    run on this platform.
    """
    generic: set[str] = set()
    sources: list[str] = []
    for raw in config_text.splitlines():
        line = raw.strip()
        if not re.match(r"(?:ssh|http|telnet)\s", line, re.IGNORECASE):
            continue
        parts = line.split()
        if len(parts) >= 2:
            generic.add(parts[1])
        found = _ASA_MANAGEMENT_LINE.match(line)
        if not found:
            continue
        address, mask = found.group(2), found.group(3)
        try:
            if mask is None:
                # IPv6 is written ``ssh 2001:db8::/32 inside``.
                network = ipaddress.ip_network(address, strict=False)
            else:
                network = ipaddress.ip_network(f"{address}/{mask}", strict=False)
        except ValueError:
            continue
        sources.append(str(network))
    return generic, sorted(set(sources))


# --------------------------------------------------------------------------
# Syslog severity per destination
# --------------------------------------------------------------------------

_SEVERITY_NAMES = {
    "emergencies": 0, "alerts": 1, "critical": 2, "errors": 3,
    "warnings": 4, "notifications": 5, "informational": 6, "debugging": 7,
}
#: ``logging trap informational``, ``logging buffered 16384 debugging`` (IOS
#: states a buffer size first), ``logging console 3``.  A named ``logging
#: list`` in place of a level is a filter this reader cannot rank, so it is
#: skipped rather than guessed.
_SYSLOG_DESTINATION = re.compile(
    r"^logging\s+(trap|buffered|console|monitor|asdm|history)\s+(?:\d{3,}\s+)?(\S+)\s*$",
    re.IGNORECASE,
)


def syslog_severities(config_text: str, require_enable: bool) -> dict[str, int]:
    """Per-destination syslog severity, numbered 0 (emergency) to 7 (debug).

    ``logging trap`` is the level sent to the syslog server -- the one an
    investigation relies on -- and was never read.  On the ASA nothing is
    logged at all without ``logging enable``, so the levels are not reported
    as in force when that line is absent (``require_enable``).
    """
    if require_enable and not re.search(r"^logging\s+enable\s*$", config_text, re.IGNORECASE | re.MULTILINE):
        return {}
    severities: dict[str, int] = {}
    for raw in config_text.splitlines():
        found = _SYSLOG_DESTINATION.match(raw.strip())
        if not found:
            continue
        level = found.group(2).lower()
        value = int(level) if level.isdigit() and int(level) <= 7 else _SEVERITY_NAMES.get(level)
        if value is not None:
            severities[found.group(1).lower()] = value
    return severities


# --------------------------------------------------------------------------
# SNMPv3 notification targets (ASA form)
# --------------------------------------------------------------------------

_SNMP_GROUP = re.compile(r"^snmp-server\s+group\s+(\S+)\s+v3\s+(noauth|auth|priv)\b", re.IGNORECASE)
_SNMP_USER = re.compile(r"^snmp-server\s+user\s+(\S+)\s+(\S+)\s+v3\b(?P<rest>.*)$", re.IGNORECASE)
_SNMP_HOST = re.compile(
    r"^snmp-server\s+host\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*)\b(?P<rest>.*)$",
    re.IGNORECASE,
)


def asa_snmp_v3_targets_without_privacy(config_text: str) -> list[str]:
    """ASA v3 notification targets whose user's group is below ``priv``.

    The ASA states the security level on the group (``snmp-server group G v3
    auth``), binds a user to it (``snmp-server user U G v3 ...``), and names
    only the user on the target (``snmp-server host outside 192.0.2.5 version
    3 U``).  A ``poll``-only host receives no notification, so it is not one.
    """
    groups: dict[str, str] = {}
    users: dict[str, str] = {}
    lines = [raw.strip() for raw in config_text.splitlines()]
    for line in lines:
        group = _SNMP_GROUP.match(line)
        if group:
            groups[group.group(1).lower()] = group.group(2).lower()
    for line in lines:
        user = _SNMP_USER.match(line)
        if not user:
            continue
        level = groups.get(user.group(2).lower())
        if level is None:
            rest = user.group("rest").lower()
            level = "priv" if re.search(r"\bpriv\b", rest) else ("auth" if re.search(r"\bauth\b", rest) else None)
        if level:
            users[user.group(1).lower()] = level
    targets: list[str] = []
    for line in lines:
        host = _SNMP_HOST.match(line)
        if not host:
            continue
        rest = host.group("rest").split()
        lowered = [token.lower() for token in rest]
        if "poll" in lowered and "trap" not in lowered:
            continue
        if "version" not in lowered:
            continue
        at = lowered.index("version")
        if at + 2 >= len(rest) or lowered[at + 1] != "3":
            continue
        level = users.get(lowered[at + 2])
        if level and level != "priv":
            targets.append(f"{host.group(2)} ({level})")
    return sorted(set(targets))


# --------------------------------------------------------------------------
# VPN tunnels and the IKE / IPsec proposal
# --------------------------------------------------------------------------

_CRYPTO_MAP = re.compile(r"^crypto\s+map\s+(\S+)\s+(\d+)\s*(.*)$", re.IGNORECASE)
_CRYPTO_MAP_APPLIED = re.compile(r"^crypto\s+map\s+(\S+)\s+interface\s+\S+", re.IGNORECASE)
_DYNAMIC_MAP = re.compile(r"^crypto\s+dynamic-map\s+(\S+)\s+(\d+)\s*(.*)$", re.IGNORECASE)
_IPSEC_PROFILE = re.compile(r"^crypto\s+ipsec\s+profile\s+(\S+)\s*$", re.IGNORECASE)
_INTERFACE = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)


def _blocks(config_text: str):
    """Yield ``(header, [indented lines])`` for each top-level statement."""
    header: str | None = None
    body: list[str] = []
    for raw in config_text.splitlines():
        if not raw.strip() or raw.strip() == "!":
            continue
        if raw[:1].isspace():
            if header is not None:
                body.append(raw.strip())
            continue
        if header is not None:
            yield header, body
        header, body = raw.strip(), []
    if header is not None:
        yield header, body


class _MapEntry:
    def __init__(self) -> None:
        self.peers: list[str] = []
        self.dynamic = False
        self.pfs = False
        self.pfs_group: str | None = None
        self.proposals: list[str] = []


def _apply_map_setting(entry: _MapEntry, setting: str) -> None:
    tokens = setting.split()
    lowered = [token.lower() for token in tokens]
    if lowered[:2] == ["set", "peer"]:
        entry.peers.extend(tokens[2:])
    elif lowered[:2] == ["set", "pfs"]:
        entry.pfs = True
        if len(lowered) > 2:
            entry.pfs_group = re.sub(r"\D", "", lowered[2]) or None
    elif lowered[:1] == ["set"] and ("transform-set" in lowered or "ipsec-proposal" in lowered):
        key = "transform-set" if "transform-set" in lowered else "ipsec-proposal"
        entry.proposals.extend(token.lower() for token in tokens[lowered.index(key) + 1 :])
    elif "ipsec-isakmp" in lowered and "dynamic" in lowered:
        entry.dynamic = True


def _crypto_map_entries(config_text: str) -> tuple[dict[tuple[str, str], _MapEntry], dict[tuple[str, str], _MapEntry], set[str]]:
    static: dict[tuple[str, str], _MapEntry] = {}
    dynamic: dict[tuple[str, str], _MapEntry] = {}
    applied: set[str] = set()
    for header, body in _blocks(config_text):
        if _INTERFACE.match(header):
            # IOS applies a map under the interface: `` crypto map NAME``.
            for line in body:
                found = re.match(r"crypto\s+map\s+(\S+)\s*$", line, re.IGNORECASE)
                if found:
                    applied.add(found.group(1).lower())
            continue
        on_interface = _CRYPTO_MAP_APPLIED.match(header)
        if on_interface:
            applied.add(on_interface.group(1).lower())
            continue
        for pattern, store in ((_CRYPTO_MAP, static), (_DYNAMIC_MAP, dynamic)):
            found = pattern.match(header)
            if not found:
                continue
            entry = store.setdefault((found.group(1), found.group(2)), _MapEntry())
            # ASA writes each setting on its own top-level line
            # (``crypto map M 10 set peer X``); IOS opens a block
            # (``crypto map M 10 ipsec-isakmp``) and indents them.
            _apply_map_setting(entry, found.group(3))
            for line in body:
                _apply_map_setting(entry, line)
    return static, dynamic, applied


def vpn_tunnels(config_text: str) -> list[VpnConfiguration]:
    """Site-to-site and remote-access VPNs the export defines.

    A crypto map entry is a tunnel to the peers it names; one that points at a
    dynamic map accepts any peer, which is remote access and recorded the way
    a FortiGate SSL-VPN is.  An entry whose map is applied to no interface is
    not negotiated, so it is recorded as disabled.  A tunnel interface
    protected by an IPsec profile (IOS and ASA virtual tunnel interfaces) is a
    tunnel to its ``tunnel destination``.
    """
    static, _dynamic, applied = _crypto_map_entries(config_text)
    tunnels: list[VpnConfiguration] = []
    for (name, sequence), entry in static.items():
        enabled = name.lower() in applied
        if entry.dynamic:
            peer = "remote-access"
        else:
            peer = ", ".join(dict.fromkeys(entry.peers)) or None
        tunnels.append(VpnConfiguration(name=f"crypto map {name} {sequence}", enabled=enabled, peer=peer))
    for header, body in _blocks(config_text):
        interface = _INTERFACE.match(header)
        if interface:
            lowered = [line.lower() for line in body]
            if not any(line.startswith("tunnel protection ipsec") for line in lowered):
                continue
            destination = next(
                (line.split()[2] for line in body if line.lower().startswith("tunnel destination ") and len(line.split()) > 2),
                None,
            )
            tunnels.append(
                VpnConfiguration(name=interface.group(1), enabled="shutdown" not in lowered, peer=destination)
            )
        elif header.lower() == "webvpn":
            # Clientless / AnyConnect SSL VPN listens on each ``enable IFNAME``.
            if any(re.match(r"enable\s+\S+", line, re.IGNORECASE) for line in body):
                tunnels.append(VpnConfiguration(name="webvpn", enabled=True, peer="remote-access"))
    # AnyConnect over IKEv2 listens on ``crypto ikev2 enable IFNAME client-services``.
    for match in re.finditer(r"^crypto\s+ikev2\s+enable\s+(\S+).*\bclient-services\b", config_text, re.IGNORECASE | re.MULTILINE):
        tunnels.append(VpnConfiguration(name=f"ikev2 client-services {match.group(1)}", enabled=True, peer="remote-access"))
    return tunnels


_ENCRYPTION_RANK = {"DES": 0, "3DES": 1, "AES-128": 2, "AES-192": 3, "AES-256": 4}
_HASH_RANK = {"MD5": 0, "SHA1": 1, "SHA256": 2, "SHA384": 3, "SHA512": 4}
#: RFC 8247 s2.4 MUST NOT / SHOULD NOT groups, as the VPN baseline check uses.
_WEAK_GROUPS = {1, 2, 5, 22, 23, 24}


def _encryption(token: str, following: str | None = None) -> str | None:
    """``aes-256``, ``aes`` (128), IOS ``aes 256``, ``aes-cbc-256``, ``aes-gcm-256``."""
    value = token.lower().removeprefix("esp-")
    if value in {"des", "3des"}:
        return value.upper()
    if not value.startswith(("aes", "gcm")):
        return None
    bits = re.search(r"(128|192|256)", value)
    if bits:
        return f"AES-{bits.group(1)}"
    if following and following in {"128", "192", "256"}:
        return f"AES-{following}"
    return "AES-128"


def _hash(token: str) -> str | None:
    """``sha`` (SHA-1), ``sha-256``, ``sha256``, ``esp-sha-hmac``, ``md5``."""
    value = token.lower().removeprefix("esp-").removesuffix("-hmac").replace("-", "")
    if value == "md5":
        return "MD5"
    if value in {"sha", "sha1"}:
        return "SHA1"
    if value in {"sha256", "sha384", "sha512"}:
        return value.upper()
    return None


def _weakest(values: list[str], rank: dict[str, int]) -> str | None:
    return min(values, key=lambda value: rank[value]) if values else None


def _weakest_group(groups: list[int]) -> str | None:
    if not groups:
        return None
    weak = sorted(group for group in groups if group in _WEAK_GROUPS)
    return str(weak[0] if weak else min(groups))


def _read_algorithms(lines: list[str], encryption: list[str], hashes: list[str], groups: list[int], lifetimes: list[int]) -> None:
    for line in lines:
        tokens = line.split()
        if not tokens:
            continue
        key = tokens[0].lower()
        values = tokens[1:]
        if key in {"encryption", "encr"}:
            for index, token in enumerate(values):
                found = _encryption(token, values[index + 1] if index + 1 < len(values) else None)
                if found:
                    encryption.append(found)
        elif key in {"hash", "integrity"}:
            hashes.extend(found for token in values if (found := _hash(token)))
        elif key == "group":
            groups.extend(int(token) for token in values if token.isdigit())
        elif key == "lifetime":
            numbers = [token for token in values if token.isdigit()]
            if numbers:
                lifetimes.append(int(numbers[0]))


def vpn_crypto(config_text: str, asa_platform: bool) -> VpnCryptoSettings:
    """The IKE and IPsec proposal, read from the policies that define it.

    Each value is the *weakest* one offered: a responder accepts any proposal
    in its set, so the weakest entry is the one an attacker can choose.  On
    the ASA an IKE version's policies are offered only when it is enabled on
    an interface (``crypto ikev1 enable outside``), so a version with no
    ``enable`` line is not read -- unless neither version has one, which is an
    incomplete export rather than a device with IKE switched off.
    """
    ikev1_enabled = bool(re.search(r"^crypto\s+(?:ikev1|isakmp)\s+enable\b", config_text, re.IGNORECASE | re.MULTILINE))
    ikev2_enabled = bool(re.search(r"^crypto\s+ikev2\s+enable\b", config_text, re.IGNORECASE | re.MULTILINE))
    if not asa_platform or not (ikev1_enabled or ikev2_enabled):
        ikev1_enabled = ikev2_enabled = True

    p1_encryption: list[str] = []
    p1_hash: list[str] = []
    p1_groups: list[int] = []
    lifetimes: list[int] = []
    versions: set[str] = set()
    transform_sets: dict[str, tuple[list[str], list[str]]] = {}
    profiles: list[_MapEntry] = []
    split: set[str] = set()
    tls: str | None = None

    for header, body in _blocks(config_text):
        lowered = header.lower()
        ikev1 = re.match(r"crypto\s+(?:ikev1|isakmp)\s+policy\s+\d+\s*(.*)$", header, re.IGNORECASE)
        ikev2 = re.match(r"crypto\s+ikev2\s+(?:policy|proposal)\s+\S+\s*$", header, re.IGNORECASE)
        if ikev1 and ikev1_enabled:
            versions.add("ikev1")
            # ASA 8.2 wrote each attribute on the header line.
            _read_algorithms([ikev1.group(1), *body], p1_encryption, p1_hash, p1_groups, lifetimes)
        elif ikev2 and ikev2_enabled:
            versions.add("ikev2")
            _read_algorithms(body, p1_encryption, p1_hash, p1_groups, lifetimes)
        elif re.match(r"crypto\s+ipsec\s+(?:ikev1\s+)?transform-set\s+\S+\s", header, re.IGNORECASE):
            tokens = header.split()
            at = [token.lower() for token in tokens].index("transform-set")
            name = tokens[at + 1].lower()
            rest = tokens[at + 2 :]
            encryption: list[str] = []
            hashes: list[str] = []
            for index, token in enumerate(rest):
                found = _encryption(token, rest[index + 1] if index + 1 < len(rest) else None)
                if found and token.lower().startswith("esp-") and "hmac" not in token.lower():
                    encryption.append(found)
                elif (digest := _hash(token)) and "hmac" in token.lower():
                    hashes.append(digest)
            transform_sets[name] = (encryption, hashes)
        elif re.match(r"crypto\s+ipsec\s+ikev2\s+ipsec-proposal\s+\S+", header, re.IGNORECASE):
            name = header.split()[-1].lower()
            encryption, hashes = [], []
            for line in body:
                found = re.match(r"protocol\s+esp\s+(encryption|integrity)\s+(.+)$", line, re.IGNORECASE)
                if not found:
                    continue
                values = found.group(2).split()
                if found.group(1).lower() == "encryption":
                    encryption.extend(
                        value for index, token in enumerate(values)
                        if (value := _encryption(token, values[index + 1] if index + 1 < len(values) else None))
                    )
                else:
                    hashes.extend(value for token in values if (value := _hash(token)))
            transform_sets[name] = (encryption, hashes)
        elif _IPSEC_PROFILE.match(header):
            entry = _MapEntry()
            for line in body:
                _apply_map_setting(entry, line)
            profiles.append(entry)
        elif lowered.startswith("group-policy ") or lowered.startswith("split-tunnel-policy"):
            for line in [header, *body]:
                found = re.search(r"split-tunnel-policy\s+(\S+)", line, re.IGNORECASE)
                if found:
                    split.add(found.group(1).lower())
        elif lowered.startswith("ssl server-version "):
            tls = header.split()[2].upper().replace("TLSV", "TLS")

    static, dynamic, _applied = _crypto_map_entries(config_text)
    entries = [entry for entry in [*static.values(), *dynamic.values(), *profiles] if not entry.dynamic]
    referenced = {name for entry in entries for name in entry.proposals}
    chosen = [value for name, value in transform_sets.items() if not referenced or name in referenced]
    p2_encryption = [item for encryption, _ in chosen for item in encryption]
    p2_hash = [item for _, hashes in chosen for item in hashes]
    pfs_groups = [int(entry.pfs_group) for entry in entries if entry.pfs_group and entry.pfs_group.isdigit()]

    if split & {"tunnelspecified", "excludespecified"}:
        split_tunnel: bool | None = True
    elif "tunnelall" in split:
        split_tunnel = False
    else:
        split_tunnel = None

    return VpnCryptoSettings(
        ike_version="ikev1" if "ikev1" in versions else ("ikev2" if versions else None),
        phase1_encryption=_weakest(p1_encryption, _ENCRYPTION_RANK),
        phase1_hash=_weakest(p1_hash, _HASH_RANK),
        phase1_dh_group=_weakest_group(p1_groups),
        phase1_lifetime_seconds=max(lifetimes) if lifetimes else None,
        phase2_encryption=_weakest(p2_encryption, _ENCRYPTION_RANK),
        phase2_hash=_weakest(p2_hash, _HASH_RANK),
        phase2_dh_group=_weakest_group(pfs_groups),
        # PFS is off on a Cisco crypto map unless ``set pfs`` says otherwise,
        # and the running-config prints it whenever it is set.
        pfs_enabled=all(entry.pfs for entry in entries) if entries else None,
        tls_min_version=tls,
        split_tunnel_enabled=split_tunnel,
    )


# --------------------------------------------------------------------------
# Time ranges (rule schedules)
# --------------------------------------------------------------------------

_MONTHS = {
    name: index
    for index, names in enumerate(
        (("jan", "january"), ("feb", "february"), ("mar", "march"), ("apr", "april"),
         ("may",), ("jun", "june"), ("jul", "july"), ("aug", "august"),
         ("sep", "sept", "september"), ("oct", "october"), ("nov", "november"), ("dec", "december")),
        start=1,
    )
    for name in names
}
_STAMP = re.compile(r"(\d{1,2}):(\d{2})\s+(\d{1,2})\s+([A-Za-z]+)\s+(\d{4})")


def _stamp(text: str) -> str | None:
    """``23:59 31 December 2025`` -> ``2025-12-31 23:59``."""
    found = _STAMP.search(text)
    if not found:
        return None
    hour, minute, day, month, year = found.groups()
    number = _MONTHS.get(month.lower())
    if number is None:
        return None
    return f"{year}-{number:02d}-{int(day):02d} {int(hour):02d}:{minute}"


def time_ranges(config_text: str) -> list[ScheduleObject]:
    """``time-range NAME`` with its ``absolute`` and ``periodic`` lines.

    An ``absolute ... end`` bounds the range however many ``periodic`` lines
    it has, so it is recorded as a one-time window: a rule on it stops
    matching at the end date, which is what the expired-schedule control
    needs to know.  NX-OS numbers each line (``10 absolute ...``).
    """
    schedules: list[ScheduleObject] = []
    for header, body in _blocks(config_text):
        found = re.match(r"time-range\s+(\S+)\s*$", header, re.IGNORECASE)
        if not found:
            continue
        start = end = None
        days: list[str] = []
        for raw in body:
            line = re.sub(r"^\d+\s+", "", raw)
            lowered = line.lower()
            if lowered.startswith("absolute"):
                start_at = lowered.find("start ")
                end_at = lowered.find("end ")
                if start_at >= 0:
                    start = _stamp(line[start_at:end_at if end_at > start_at else None])
                if end_at >= 0:
                    end = _stamp(line[end_at:])
            elif lowered.startswith("periodic"):
                days.extend(token for token in line.split()[1:] if token.isalpha() and token.lower() != "to")
        # An ``absolute`` line makes it a dated window (open-ended without an
        # ``end``); otherwise it repeats on the ``periodic`` days.
        kind = "onetime" if start or end else "recurring"
        schedules.append(ScheduleObject(name=found.group(1), kind=kind, start=start, end=end, days=days))
    return schedules
