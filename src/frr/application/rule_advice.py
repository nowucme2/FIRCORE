"""What to do about one rule, in terms of that rule.

A rule finding's recommendation came from the control catalog, so all 88
clear-text instances on one FortiGate carried the same paragraph -- "SSH for
Telnet, HTTPS for HTTP, SFTP or FTPS for FTP, LDAPS for LDAP" -- including the
rule that allows HTTP and nothing else. The evidence already said exactly what
each rule allows; the advice did not use it.

This writes the advice from the common rule model, so it is the same code for
every vendor, and holds to three rules:

* it names only services, sources and destinations found on the rule;
* a service known only by name (``rdp``, ``http``) is called by that name --
  no port is invented for it;
* where the rule does not give enough to say something specific, it returns
  ``None`` and the finding keeps the catalog's general advice.

Fixed wording, no model: the same rule always gets the same text.
"""

from frr.application.flow_semantics import (
    address_shape,
    display_value,
    flatten_address_values,
    is_negated,
    service_shape,
)
from frr.application.rule_positions import policy_ref
from frr.domain.common_model import SecurityPolicy

#: The encrypted replacement for a clear-text protocol, and the port it uses,
#: so the advice can say whether the rule already allows it.
_ENCRYPTED = {
    "http": ("HTTPS", 443),
    "web-browsing": ("HTTPS", 443),
    "telnet": ("SSH", 22),
    "ftp": ("SFTP (tcp/22) or FTPS", 22),
    "ftp-data": ("SFTP (tcp/22) or FTPS", 22),
    "tftp": ("SFTP or SCP over SSH", 22),
    "ldap": ("LDAPS", 636),
    "cldap": ("LDAP signing and sealing (CLDAP has no encrypted form; limit it to domain members)", None),
    "pop3": ("POP3S", 995),
    "imap": ("IMAPS", 993),
    # smtp is handled apart in ``_clear_text``: tcp/25 is how mail servers
    # deliver to each other, so "replace it with SMTPS" stops inbound mail.
    "snmp": ("SNMPv3 with authentication and privacy", None),
    "syslog": ("syslog over TLS", 6514),
    "syslog-tcp/rsh": ("syslog over TLS (tcp/6514), or SSH if this is rsh", 6514),
    "rsync": ("rsync over SSH", 22),
    "finger": (None, None),
    "rexec": ("SSH", 22),
    "rlogin": ("SSH", 22),
    "rsh": ("SSH", 22),
    "rfb": ("VNC tunnelled over SSH or a VPN", None),
    "vnc": ("VNC tunnelled over SSH or a VPN", None),
    "x11": ("X11 forwarded over SSH", None),
}

_ANY = {"", "any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"}


def _is_any(values: list[str]) -> bool:
    return not values or any(value.strip().lower() in _ANY or is_negated(value) for value in values)


def _scope(values: list[str], limit: int = 3) -> str:
    """``any address``, ``any address except LAN_NET``, ``10.1.0.0/16 and 4 more``."""
    negated = [value for value in values if is_negated(value)]
    if negated:
        return "any address except " + ", ".join(display_value(v)[len("any except "):] for v in negated[:limit]) + (
            f" and {len(negated) - limit} more" if len(negated) > limit else ""
        )
    if _is_any(values):
        return "any address"
    rendered = [address_shape(value).label for value in flatten_address_values(values)]
    if not rendered:
        return "any address"
    shown = ", ".join(rendered[:limit])
    return f"{shown} and {len(rendered) - limit} more" if len(rendered) > limit else shown


def _name(policy: SecurityPolicy) -> str:
    number = policy_ref(policy)
    sequence = f" {number}" if number else ""
    return f'Rule "{policy.name}"{sequence}'


def _allows_port(policy: SecurityPolicy, port: int | None) -> bool:
    if port is None:
        return False
    return any(service_shape(value).covers_port(port) for value in policy.services)


def _join(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return f"{', '.join(items[:-1])} and {items[-1]}"


def _protocol(label: str) -> str:
    """``http (tcp/80)`` -> ``http``; ``http (service HTTP)`` -> ``http``."""
    return label.split(" ", 1)[0].strip().lower()


def rule_advice(control_id: str, policy: SecurityPolicy, matched: tuple[str, ...] = ()) -> str | None:
    """The rule-specific recommendation for ``control_id``, or ``None``."""
    builder = _BUILDERS.get(control_id)
    if builder is None or not policy.name:
        return None
    return builder(policy, list(matched))


def _clear_text(policy: SecurityPolicy, matched: list[str]) -> str | None:
    if not matched:
        return None
    source, destination = _scope(policy.sources), _scope(policy.destinations)
    parts = [f"{_name(policy)} allows {_join(matched)} from {source} to {destination}."]
    replacements: list[str] = []
    no_equivalent: list[str] = []
    mail = False
    for label in matched:
        protocol = _protocol(label)
        if protocol == "smtp":
            mail = True
            continue
        alternative, port = _ENCRYPTED.get(protocol, (None, None))
        if alternative is None:
            no_equivalent.append(protocol)
            continue
        already = " (the rule already allows it)" if _allows_port(policy, port) else ""
        text = f"{protocol} with {alternative}{already}"
        if text not in replacements:
            replacements.append(text)
    if replacements:
        parts.append(f"Replace {_join(replacements)}, then remove the clear-text service from this rule.")
    if no_equivalent:
        parts.append(f"{_join(sorted(set(no_equivalent)))} has no encrypted form; remove it unless it is still required.")
    if mail:
        parts.append(
            "SMTP on tcp/25 is clear text unless the two mail servers negotiate STARTTLS, which the "
            "firewall configuration cannot show. Server-to-server delivery has to stay on tcp/25, so "
            "require TLS on the mail server (enforced TLS for partner domains) rather than removing the "
            "port; mail clients and applications that submit mail should use tcp/587 with STARTTLS or "
            "SMTPS on tcp/465."
        )
    if _is_any(policy.destinations):
        parts.append(
            "The destination is any address, so the unencrypted session can reach any host; "
            "restrict it to the servers that need it."
        )
    return " ".join(parts)


def _remote_desktop(policy: SecurityPolicy, matched: list[str]) -> str | None:
    if not matched:
        return None
    source, destination = _scope(policy.sources), _scope(policy.destinations)
    parts = [f"{_name(policy)} allows {_join(matched)} from {source} to {destination}."]
    if _is_any(policy.sources):
        parts.append(
            "Any source can open a desktop session: restrict the source to a jump host or the "
            "management network."
        )
    else:
        parts.append(f"Confirm that the source ({source}) is an administrator jump host or management network, not a user network.")
    if _is_any(policy.destinations):
        parts.append("Restrict the destination to the hosts that are meant to be administered this way.")
    parts.append("Require MFA on the jump host or remote-desktop gateway.")
    return " ".join(parts)


def _database(policy: SecurityPolicy, matched: list[str]) -> str | None:
    if not matched:
        return None
    source, destination = _scope(policy.sources), _scope(policy.destinations)
    parts = [f"{_name(policy)} allows {_join(matched)} from {source} to {destination}."]
    if _is_any(policy.sources):
        parts.append(
            "Any source can reach the database directly: restrict the source to the application "
            "servers that use it."
        )
    else:
        parts.append(
            f"Confirm that the source ({source}) is the application tier that needs this database; "
            "users should reach data through the application."
        )
    if _is_any(policy.destinations):
        parts.append("Restrict the destination to the database servers.")
    return " ".join(parts)


def _any_service(policy: SecurityPolicy, matched: list[str]) -> str | None:
    source, destination = _scope(policy.sources), _scope(policy.destinations)
    learn = (
        "The rule logs its traffic, so its logs show which ports are in use."
        if policy.logging_enabled
        else "The rule does not log, so enable logging for a period first to learn which ports are in use."
    )
    return (
        f"{_name(policy)} allows every service from {source} to {destination}. Replace the "
        f"unrestricted service with the ports the application uses. {learn}"
    )


def _services_text(policy: SecurityPolicy) -> str:
    if _is_any(policy.services):
        return "every service"
    shown = [display_value(value) for value in policy.services[:4]]
    extra = f" and {len(policy.services) - 4} more" if len(policy.services) > 4 else ""
    return f"{', '.join(shown)}{extra}"


def _any_destination(policy: SecurityPolicy, matched: list[str]) -> str | None:
    return (
        f"{_name(policy)} allows {_scope(policy.sources)} to any destination on "
        f"{_services_text(policy)}. Restrict the destination to the hosts or networks this "
        "traffic is for; if it is internet access, send it through the web proxy."
    )


def _any_source(policy: SecurityPolicy, matched: list[str]) -> str | None:
    return (
        f"{_name(policy)} allows any source to {_scope(policy.destinations)} on "
        f"{_services_text(policy)}. Restrict the source to the hosts or networks that need this "
        "access."
    )


def _wide_range(policy: SecurityPolicy, matched: list[str]) -> str | None:
    from frr.application.flow_assessment import wide_port_spans

    spans = wide_port_spans(policy)
    if not spans:
        return None
    shown = _join([f"{proto}/{low}-{high}" for _, proto, low, high in spans[:3]])
    rpc = any(low >= 49152 and high <= 65535 for _, _, low, high in spans)
    tail = (
        " 49152-65535 is the Windows RPC dynamic range: where Active Directory or RPC needs it, "
        "restrict the source and destination to the servers that use it."
        if rpc
        else ""
    )
    return (
        f"{_name(policy)} opens {shown} from {_scope(policy.sources)} to {_scope(policy.destinations)}. "
        f"Replace the range with the specific ports the application uses.{tail}"
    )


_BUILDERS = {
    "FRR-POLICY-009": _clear_text,
    "FRR-POLICY-010": _remote_desktop,
    "FRR-POLICY-011": _database,
    "FRR-POLICY-008": _any_service,
    "FRR-POLICY-007": _any_destination,
    "FRR-POLICY-006": _any_source,
    "FRR-POLICY-023": _wide_range,
}
