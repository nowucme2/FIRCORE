"""Centralised administrator login on a FortiGate, read parameter by parameter.

The context parser cannot answer this. On a multi-VDOM export the admin account
is in ``config global`` and the TACACS+/RADIUS servers and the group joining
them are in the management VDOM, so the global context saw an admin with
``set remote-auth enable`` and no server, and ``FRR-AAA-001`` reported "No
centralised authentication server configured" on a device that logs every
administrator in through Cisco ISE. A plain yes would have been wrong too: on
that device ``set authorization`` was absent from both TACACS+ servers, so the
``accprofile-override`` meant to take the profile from ISE had nothing to apply
and every TACACS+ login got the account's ``super_admin``.

So the whole export is walked once, with line numbers, and each setting the
login depends on is reported as enabled, missing or weak -- and for a missing
one, the line of the block it belongs in.
"""

import re
from dataclasses import dataclass, field

from frr.domain.common_model import CentralAuthParameter

_TOKEN = re.compile(r'"([^"]*)"|(\S+)')
_SERVER_BLOCKS = {"user tacacs+": "TACACS+", "user radius": "RADIUS", "user ldap": "LDAP"}
_OFF = {"disable", "disabled", "none", "off", ""}


@dataclass
class _Header:
    kind: str  # config | edit
    name: str
    line: int
    text: str


@dataclass
class _Block:
    name: str
    vdom: str | None
    line: int
    path: str
    settings: dict[str, tuple[str, int, str]] = field(default_factory=dict)

    def value(self, key: str) -> str | None:
        found = self.settings.get(key)
        return found[0] if found else None

    def line_of(self, key: str) -> int | None:
        found = self.settings.get(key)
        return found[1] if found else None

    def text_of(self, key: str) -> str | None:
        found = self.settings.get(key)
        return found[2] if found else None

    def enabled(self, key: str) -> bool:
        return (self.value(key) or "").lower() not in _OFF


@dataclass
class _Index:
    servers: dict[str, list[_Block]] = field(default_factory=dict)  # kind -> blocks
    groups: list[_Block] = field(default_factory=list)
    admins: list[_Block] = field(default_factory=list)
    #: First line of each `config <section>` per VDOM, to say where to add one.
    sections: dict[tuple[str | None, str], _Header] = field(default_factory=dict)
    vdom_lines: dict[str, int] = field(default_factory=dict)
    management_vdom: str = "root"
    multi_vdom: bool = False


def _tokens(value: str) -> list[str]:
    return [quoted if quoted else bare for quoted, bare in _TOKEN.findall(value)]


def _vdom(stack: list[_Header]) -> str | None:
    if stack and stack[0].kind == "config" and stack[0].name == "vdom":
        return stack[1].name if len(stack) > 1 and stack[1].kind == "edit" else None
    if stack and stack[0].kind == "config" and stack[0].name == "global":
        return "global"
    return None


def _index(lines: list[str]) -> _Index:
    index = _Index()
    stack: list[_Header] = []
    blocks: dict[int, _Block] = {}  # id of the edit header -> block
    for number, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        lowered = text.lower()
        if lowered.startswith("config "):
            name = text[7:].strip()
            header = _Header("config", name.lower(), number, text)
            if name.lower() == "vdom" and not stack:
                index.multi_vdom = True
            vdom = _vdom(stack)
            index.sections.setdefault((vdom, name.lower()), header)
            # The `edit root` a VDOM's configuration actually sits under, not
            # the bare declaration list at the top of the export.
            if len(stack) == 2 and stack[0].name == "vdom" and stack[1].kind == "edit":
                index.vdom_lines.setdefault(stack[1].name, stack[1].line)
            stack.append(header)
            continue
        if lowered.startswith("edit "):
            name = " ".join(_tokens(text[5:])) or text[5:].strip()
            header = _Header("edit", name, number, text)
            stack.append(header)
            parent = stack[-2] if len(stack) > 1 else None
            if parent is not None and parent.kind == "config":
                section = parent.name
                target = None
                if section in _SERVER_BLOCKS:
                    target = index.servers.setdefault(section, [])
                elif section == "user group":
                    target = index.groups
                elif section == "system admin":
                    target = index.admins
                if target is not None:
                    block = _Block(
                        name=name,
                        vdom=_vdom(stack[:-1]),
                        line=number,
                        path=" > ".join(item.text for item in stack),
                    )
                    target.append(block)
                    blocks[id(header)] = block
            continue
        if lowered == "next":
            while stack and stack[-1].kind != "edit":
                stack.pop()
            if stack:
                stack.pop()
            continue
        if lowered == "end":
            while stack and stack[-1].kind == "edit":
                stack.pop()
            if stack:
                stack.pop()
            continue
        if lowered.startswith("set ") and stack:
            key, _, value = text[4:].partition(" ")
            owner = blocks.get(id(stack[-1]))
            if owner is not None:
                owner.settings.setdefault(key.lower(), (value.strip(), number, text))
            elif (
                key.lower() == "management-vdom"
                and stack[-1].kind == "config"
                and stack[-1].name == "system global"
            ):
                index.management_vdom = (_tokens(value) or ["root"])[0]
    return index


def _param(key, label, status, required, detail, line=None, text=None, context=None, hint=None):
    return CentralAuthParameter(
        key=key,
        label=label,
        status=status,
        required=required,
        detail=detail,
        line_number=line,
        line=text,
        context=context,
        hint=hint,
    )


def assess_central_auth(lines: list[str]) -> list[CentralAuthParameter]:
    """Each parameter centralised admin login depends on, or ``[]`` where none is.

    ``lines`` is the whole export, so a line number is the export's own.
    """
    index = _index(lines)
    all_servers = [
        (kind, block) for section, kind in _SERVER_BLOCKS.items() for block in index.servers.get(section, [])
    ]
    remote_admins = [admin for admin in index.admins if admin.enabled("remote-auth") and admin.value("remote-auth")]
    if not all_servers and not remote_admins:
        return []

    mgmt = index.management_vdom
    managed = (mgmt, None) if index.multi_vdom else (mgmt, None, "global")

    def in_mgmt(block: _Block) -> bool:
        return block.vdom in managed

    where_mgmt = f"the management VDOM ({mgmt})" if index.multi_vdom else "the configuration"
    vdom_line = index.vdom_lines.get(mgmt)
    params: list[CentralAuthParameter] = []

    # R1 -- a server to authenticate against.
    servers = [(kind, block) for kind, block in all_servers if in_mgmt(block)]
    if servers:
        kind, first = servers[0]
        params.append(_param(
            "server", "Authentication server defined", "enabled", True,
            "; ".join(f"{k} {b.name} ({' '.join(_tokens(b.value('server') or '')) or 'no address'})" for k, b in servers)
            + (f", in {where_mgmt}" if index.multi_vdom else ""),
            first.line_of("server") or first.line, first.text_of("server") or f'edit "{first.name}"', first.path,
        ))
    elif all_servers:
        kind, first = all_servers[0]
        params.append(_param(
            "server", "Authentication server defined", "weak", True,
            f"{kind} {first.name} is defined in VDOM {first.vdom}, not in {where_mgmt}, "
            "where FortiOS looks up administrator login servers.",
            first.line, f'edit "{first.name}"', first.path,
            hint=f"Define the server in {where_mgmt}.",
        ))
    else:
        params.append(_param(
            "server", "Authentication server defined", "missing", True,
            "No TACACS+, RADIUS or LDAP server is defined.",
            vdom_line, f"edit {mgmt}" if vdom_line else None,
            hint=f'Add under {where_mgmt}: config user tacacs+ / edit "<name>" / set server <ip> / set key <secret>.',
        ))

    # R2 -- a user group that carries the server.
    server_names = {block.name for _, block in servers}
    groups = [
        group for group in index.groups
        if in_mgmt(group) and server_names & set(_tokens(group.value("member") or ""))
    ]
    referenced = {(_tokens(admin.value("remote-group") or "") or [None])[0] for admin in remote_admins}
    groups.sort(key=lambda group: (group.name not in referenced, group.line))
    group = groups[0] if groups else None
    if group is not None:
        params.append(_param(
            "group", "User group links the server", "enabled", True,
            f"Group {group.name} has member(s) {', '.join(_tokens(group.value('member') or ''))}.",
            group.line_of("member"), group.text_of("member"), group.path,
        ))
    else:
        section = index.sections.get((mgmt if index.multi_vdom else None, "user group"))
        anchor_line = section.line if section else vdom_line
        params.append(_param(
            "group", "User group links the server", "missing", True,
            "No user group has an authentication server as a member.",
            anchor_line, section.text if section else None,
            hint='Add: config user group / edit "<group>" / set member "<server>".',
        ))

    # R3 -- an administrator account that logs in remotely.
    admin_section = index.sections.get(("global" if index.multi_vdom else None, "system admin"))
    if remote_admins:
        admin = remote_admins[0]
        params.append(_param(
            "remote_auth", "Admin account uses remote authentication", "enabled", True,
            f"Admin {', '.join(a.name for a in remote_admins)} has remote-auth enabled.",
            admin.line_of("remote-auth"), admin.text_of("remote-auth"), admin.path,
        ))
    else:
        params.append(_param(
            "remote_auth", "Admin account uses remote authentication", "missing", True,
            "No administrator account has remote-auth enabled, so every login is a local account.",
            admin_section.line if admin_section else None, admin_section.text if admin_section else None,
            hint='Add: config system admin / edit "<name>" / set remote-auth enable / set wildcard enable.',
        ))

    # R4 -- the account points at the group.
    if remote_admins:
        admin = remote_admins[0]
        named = (_tokens(admin.value("remote-group") or "") or [None])[0]
        if named and group is not None and named == group.name:
            params.append(_param(
                "remote_group", "Admin account points to the server group", "enabled", True,
                f"Admin {admin.name} uses remote-group {named}.",
                admin.line_of("remote-group"), admin.text_of("remote-group"), admin.path,
            ))
        elif named:
            params.append(_param(
                "remote_group", "Admin account points to the server group", "weak", True,
                f"Admin {admin.name} names remote-group {named}, which has no authentication server "
                f"as a member in {where_mgmt}.",
                admin.line_of("remote-group"), admin.text_of("remote-group"), admin.path,
                hint=f"Add the server to group {named}, or point remote-group at a group that has it.",
            ))
        else:
            params.append(_param(
                "remote_group", "Admin account points to the server group", "missing", True,
                f"Admin {admin.name} has remote-auth enabled but names no remote-group.",
                admin.line, f'edit "{admin.name}"', admin.path,
                hint=f'Add under edit "{admin.name}": set remote-group "<group>".',
            ))
    else:
        params.append(_param(
            "remote_group", "Admin account points to the server group", "missing", True,
            "No administrator account names a remote-group.",
            admin_section.line if admin_section else None, admin_section.text if admin_section else None,
            hint='Add under the remote admin account: set remote-group "<group>".',
        ))

    # H1 -- more than one server, so a single outage does not fall back to local.
    if group is not None:
        members = [block for _, block in servers if block.name in set(_tokens(group.value("member") or ""))]
        spares = sum(1 for block in members for key in ("secondary-server", "tertiary-server") if block.value(key))
        count = len(members) + spares
        params.append(_param(
            "redundancy", "More than one authentication server", "enabled" if count >= 2 else "weak", False,
            f"{count} server(s) reachable through group {group.name}.",
            group.line_of("member"), group.text_of("member"), group.path,
            hint=None if count >= 2 else "Add a second server to the group, or set secondary-server on RADIUS.",
        ))

    # H2 -- TACACS+ authorization, without which accprofile-override does nothing.
    override = [admin for admin in remote_admins if admin.enabled("accprofile-override") and admin.value("accprofile-override")]
    tacacs = [block for kind, block in servers if kind == "TACACS+"]
    if group is not None:
        tacacs = [block for block in tacacs if block.name in set(_tokens(group.value("member") or ""))]
    if override and tacacs:
        off = [block for block in tacacs if (block.value("authorization") or "").lower() != "enable"]
        if not off:
            params.append(_param(
                "authorization", "Server assigns the admin profile (TACACS+ authorization)", "enabled", False,
                f"set authorization enable on {', '.join(b.name for b in tacacs)}.",
                tacacs[0].line_of("authorization"), tacacs[0].text_of("authorization"), tacacs[0].path,
            ))
        else:
            fallback = " ".join(_tokens(override[0].value("accprofile") or "")) or "the account's own profile"
            params.append(_param(
                "authorization", "Server assigns the admin profile (TACACS+ authorization)", "missing", False,
                f"Admin {override[0].name} has accprofile-override enabled, but set authorization is not "
                f"enabled on {', '.join(b.name for b in off)} (FortiOS default: disable; a plain `show` "
                f"export omits defaults). FortiOS then never asks the server for a profile and every "
                f"remote login gets {fallback}.",
                off[0].line, f'edit "{off[0].name}"', off[0].path,
                hint="Add set authorization enable under "
                + ", ".join(f'edit "{b.name}" (line {b.line})' for b in off)
                + ", and have the server return the admin_prof attribute.",
            ))

    # H3 -- the profile a remote login falls back to.
    for admin in remote_admins[:1]:
        profile = (_tokens(admin.value("accprofile") or "") or [None])[0]
        if profile is None:
            continue
        weak = profile.lower() == "super_admin"
        params.append(_param(
            "default_profile", "Default profile for remote logins is least privilege",
            "weak" if weak else "enabled", False,
            f"Admin {admin.name} defaults to profile {profile}"
            + (" -- any user the server accepts gets full control whenever no profile is returned." if weak else "."),
            admin.line_of("accprofile"), admin.text_of("accprofile"), admin.path,
            hint=f'Set accprofile under edit "{admin.name}" to a read-only profile and let the server raise it.'
            if weak else None,
        ))

    # H4/H5 -- local accounts kept to break-glass, restricted and with a second factor.
    local = [admin for admin in index.admins if admin not in remote_admins]
    if local:
        unrestricted = [admin for admin in local if not admin.value("trusthost1")]
        ok = len(local) == 1 and not unrestricted
        first = unrestricted[0] if unrestricted else local[0]
        params.append(_param(
            "break_glass", "Local accounts limited to one restricted break-glass",
            "enabled" if ok else "weak", False,
            f"{len(local)} local account(s): {', '.join(a.name for a in local)}"
            + (f"; no trusthost on {', '.join(a.name for a in unrestricted)}" if unrestricted else "; all trusthost-restricted")
            + ".",
            first.line, f'edit "{first.name}"', first.path,
            hint=None if ok else "Keep one local break-glass account, restricted with trusthost; remove the rest.",
        ))
        no_mfa = [admin for admin in local if not admin.enabled("two-factor") or not admin.value("two-factor")]
        params.append(_param(
            "local_mfa", "Break-glass account has a second factor",
            "weak" if no_mfa else "enabled", False,
            (f"No set two-factor on {', '.join(a.name for a in no_mfa)}." if no_mfa
             else f"two-factor set on {', '.join(a.name for a in local)}."),
            (no_mfa or local)[0].line, f'edit "{(no_mfa or local)[0].name}"', (no_mfa or local)[0].path,
            hint=f'Add under edit "{no_mfa[0].name}": set two-factor fortitoken (or email).' if no_mfa else None,
        ))
    return params
