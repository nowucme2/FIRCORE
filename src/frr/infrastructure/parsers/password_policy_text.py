"""Administrator password policy read from text exports a vendor parser leaves unread.

The ASA parser kept `password-policy` lines only as a summary string, and the
Juniper and PAN-OS text parsers did not read the policy at all, so FRR-AUTH-001
("no password policy") was raised on exports stating one -- an FTD with
`password-policy minimum-length 3`, an SRX with `minimum-length 12;`. The
values are read into `PasswordPolicy` so the length and complexity checks judge
what the device enforces (a 3-character minimum is then reported as too short).
Check Point Gaia states its policy as ``set password-controls`` lines, which
the Gaia parser never read either.
"""

from __future__ import annotations

import re

from frr.domain.common_model import FirewallVendor, ParsedFirewallInventory, PasswordPolicy

_ASA = {
    "minimum-length": "minimum_length",
    "minimum-uppercase": "minimum_uppercase",
    "minimum-lowercase": "minimum_lowercase",
    "minimum-numeric": "minimum_numbers",
    "minimum-special": "minimum_special",
    "lifetime": "expiry_days",
}
_JUNOS = {
    "minimum-length": "minimum_length",
    "minimum-upper-cases": "minimum_uppercase",
    "minimum-lower-cases": "minimum_lowercase",
    "minimum-numerics": "minimum_numbers",
    "minimum-punctuations": "minimum_special",
}
_PANOS = {
    "minimum-length": "minimum_length",
    "minimum-uppercase-letters": "minimum_uppercase",
    "minimum-lowercase-letters": "minimum_lowercase",
    "minimum-numeric-letters": "minimum_numbers",
    "minimum-special-characters": "minimum_special",
    "password-history-count": "history_count",
    "expiration-period": "expiry_days",
}


def _read(text: str, prefix: str, fields: dict[str, str]) -> dict[str, int]:
    values: dict[str, int] = {}
    for keyword, field in fields.items():
        match = re.search(rf"{prefix}{re.escape(keyword)}\s+(\d+)\s*;?\s*$", text, re.MULTILINE)
        if match:
            values[field] = int(match.group(1))
    return values


def _asa(text: str) -> dict[str, int]:
    return _read(text, r"^password-policy\s+", _ASA)


def _junos(text: str) -> dict[str, int]:
    # `set system login password minimum-length 12`, or inside
    # `system { login { password { minimum-length 12; ... } } }`.
    values = _read(text, r"^set system login password\s+", _JUNOS)
    block = re.search(r"\blogin\s*\{.*?\bpassword\s*\{(?P<body>[^{}]*)\}", text, re.DOTALL)
    if block:
        values = {**_read(block.group("body"), r"^\s*", _JUNOS), **values}
    return values


def _panos(text: str) -> dict[str, int]:
    values = _read(text, r"^set mgt-config password-complexity\s+", _PANOS)
    block = re.search(r"\bpassword-complexity\s*\{(?P<body>[^{}]*)\}", text, re.DOTALL)
    if block:
        values = {**_read(block.group("body"), r"^\s*", _PANOS), **values}
    return values


def _checkpoint(text: str) -> dict[str, int]:
    """Gaia ``set password-controls ...``.

    ``complexity`` is the number of character types (of four) a password must
    mix, not a per-class count.  ``4`` requires every class and ``1`` requires
    none; ``2`` and ``3`` let the user choose which, so no single class is
    required and the per-class fields are left unstated for the assessor.
    History and lockout only apply when their own switch is on.
    """
    prefix = r"^set password-controls\s+"
    values = _read(text, prefix, {"min-password-length": "minimum_length", "expiration-warning-days": "expiry_warning_days"})
    expiry = re.search(rf"{prefix}password-expiration\s+(\d+)\s*$", text, re.MULTILINE)
    if expiry:
        values["expiry_days"] = int(expiry.group(1))
    complexity = re.search(rf"{prefix}complexity\s+([1-4])\s*$", text, re.MULTILINE)
    if complexity and complexity.group(1) in {"1", "4"}:
        required = 1 if complexity.group(1) == "4" else 0
        for field in ("minimum_uppercase", "minimum_lowercase", "minimum_numbers", "minimum_special"):
            values[field] = required
    if re.search(rf"{prefix}history-checking\s+on\s*$", text, re.MULTILINE):
        values.update(_read(text, prefix, {"history-length": "history_count"}))
    if re.search(rf"{prefix}deny-on-fail\s+enable\s+on\s*$", text, re.MULTILINE):
        values.update(_read(text, rf"{prefix}deny-on-fail\s+", {"failures-allowed": "lockout_threshold"}))
    return values


_READERS = {
    FirewallVendor.CISCO_ASA: _asa,
    FirewallVendor.CISCO_FIREPOWER: _asa,
    FirewallVendor.JUNIPER_SRX: _junos,
    FirewallVendor.PALO_ALTO: _panos,
    FirewallVendor.CHECK_POINT: _checkpoint,
}


def attach_password_policy(inventory: ParsedFirewallInventory, config_text: str) -> ParsedFirewallInventory:
    """Fill the policy where the parser left it unread; a parsed policy is kept as it is."""
    if not inventory.contexts:
        return inventory
    if any(context.system_settings.password_policy_settings.exported for context in inventory.contexts):
        return inventory
    reader = _READERS.get(inventory.contexts[0].vendor)
    values = reader(config_text) if reader else {}
    if values:
        for context in inventory.contexts:
            context.system_settings.password_policy_settings = PasswordPolicy(exported=True, **values)
    return inventory
