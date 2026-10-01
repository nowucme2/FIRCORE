"""High availability, read from the raw export where a vendor parser does not.

FortiGate, PAN-OS XML and pfSense/OPNsense parsers read HA themselves. The
others never did, so FRR-RESILIENCE-001 ("no high availability") fired on every
ASA, FTD, Juniper and SonicWall export -- including an ASA running failover, an
SRX chassis cluster and three SonicWalls paired with a backup unit. Each vendor
states HA in one recognisable way; where it does, the context is marked as HA.
An export that says HA is off (`no failover`) stays off.

IOS (box-to-box or inter-device stateful failover) and Check Point (Gaia VRRP,
or a cluster object in a management API export) are read the same way.
"""

from __future__ import annotations

import re

from frr.domain.common_model import FirewallVendor, HighAvailability, ParsedFirewallInventory
from frr.infrastructure.parsers.sonicwall.exp_config import decode_exp, looks_like_exp


def _asa(text: str) -> HighAvailability | None:
    lines = {line.strip().lower() for line in text.splitlines()}
    if "failover" not in lines:
        return None
    unit = next((line for line in lines if line.startswith("failover lan unit ")), "")
    return HighAvailability(enabled=True, mode=f"ASA failover{f' ({unit[18:]} unit)' if unit else ''}")


def _junos(text: str) -> HighAvailability | None:
    if re.search(r"^set chassis cluster\b", text, re.MULTILINE) or re.search(
        r"^\s*chassis\s*\{[^}]*?\bcluster\s*\{", text, re.MULTILINE | re.DOTALL
    ):
        return HighAvailability(enabled=True, mode="SRX chassis cluster")
    return None


def _panos_set(text: str) -> HighAvailability | None:
    match = re.search(r"^set deviceconfig high-availability enabled yes\b", text, re.MULTILINE)
    return HighAvailability(enabled=True, mode="PAN-OS HA") if match else None


def _ios(text: str) -> HighAvailability | None:
    """IOS stateful firewall/NAT failover between two routers.

    Two forms carry session state to a peer: IOS-XE box-to-box redundancy
    (``redundancy`` > ``application redundancy`` > ``group``) and the older
    ``redundancy inter-device`` with a ``scheme standby`` group.  A bare
    ``redundancy`` block with ``mode sso`` is supervisor redundancy inside
    one chassis and is not a second firewall, so it does not count.
    """
    if re.search(r"^redundancy\s*$.*?^\s+application redundancy\s*$.*?^\s+group\s+\d+", text, re.MULTILINE | re.DOTALL):
        return HighAvailability(enabled=True, mode="IOS box-to-box redundancy")
    if re.search(r"^redundancy inter-device\s*$\s*^\s+scheme standby\s+\S+", text, re.MULTILINE):
        return HighAvailability(enabled=True, mode="IOS stateful failover (inter-device)")
    return None


def _checkpoint(text: str) -> HighAvailability | None:
    """Gaia VRRP, or a cluster object in a management API export.

    ClusterXL membership is set with ``cpconfig`` and is not part of clish
    ``show configuration``, so a ClusterXL member cannot be recognised from
    that file.  Gaia's own VRRP is (``add mcvr vrid ...`` or the per-interface
    ``set vrrp interface ...``), and a ``mgmt_cli`` export states a cluster as
    an ``add simple-cluster`` object.
    """
    if re.search(r"^(?:add|set)\s+mcvr\s+vrid\s+\d+|^set\s+vrrp\s+interface\s+\S+", text, re.MULTILINE):
        return HighAvailability(enabled=True, mode="Gaia VRRP")
    if re.search(r"^(?:mgmt_cli\s+)?add\s+simple-cluster\s+", text, re.MULTILINE):
        return HighAvailability(enabled=True, mode="Check Point cluster")
    return None


def _sonicwall(text: str) -> HighAvailability | None:
    if not looks_like_exp(text[:4096]):
        return None
    settings = decode_exp(text) or {}
    backup = (settings.get("haBackupMacAddr") or "").strip().strip("0")
    return HighAvailability(enabled=True, mode="SonicWall HA pair") if backup else None


_DETECTORS = {
    FirewallVendor.CISCO_ASA: _asa,
    FirewallVendor.CISCO_FIREPOWER: _asa,
    FirewallVendor.JUNIPER_SRX: _junos,
    FirewallVendor.PALO_ALTO: _panos_set,
    FirewallVendor.SONICWALL: _sonicwall,
    FirewallVendor.CISCO_IOS: _ios,
    FirewallVendor.CHECK_POINT: _checkpoint,
}


def attach_high_availability(inventory: ParsedFirewallInventory, config_text: str) -> ParsedFirewallInventory:
    if not inventory.contexts or any(context.high_availability.enabled for context in inventory.contexts):
        return inventory
    detector = _DETECTORS.get(inventory.contexts[0].vendor)
    found = detector(config_text) if detector else None
    if found is not None:
        for context in inventory.contexts:
            context.high_availability = found
    return inventory
