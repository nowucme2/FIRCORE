"""What the tool examined on the thing a finding is about.

A finding states a conclusion. Without the working behind it a reader cannot
tell a tightly-scoped bastion rule from an any-to-any one -- "Allow policy
exposes RDP service" reads identically for both, which is exactly why a real
reviewer distrusted it. The same is true of every other subject: "SNMPv3
restriction is not confirmed" says nothing about which versions are enabled or
how many communities exist, and the configuration knows both.

So an observation is built for every subject a finding can be about -- a rule,
an interface, an account, a service object, a route, the VPN proposal set, the
device itself -- and resolved by the evidence location. It lives on the review
result rather than in the report writer so the report, the web UI and the API
all show the same thing.
"""

from frr.application.flow_semantics import address_shape
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import ObservationRow, SubjectObservation


_TLS_DEPTH = {
    "deep": "deep — payload is decrypted and scanned",
    "certificate": "certificate only — payload is not readable by any attached profile",
    "custom": "a custom profile — confirm on the device whether it decrypts",
    "none": "none",
}


def _row(label: str, value, concern: bool = False) -> ObservationRow:
    return ObservationRow(label=label, value=str(value), concern=concern)


def _listed(values, empty: str = "none") -> str:
    values = [str(value) for value in values if value]
    if not values:
        return empty
    shown = ", ".join(values[:6])
    return f"{shown} and {len(values) - 6} more" if len(values) > 6 else shown


class ObservationBuilder:
    """Builds one observation per subject the review looked at."""

    def build(
        self,
        contexts: list[CommonFirewallModel],
        expanded: list[CommonFirewallModel],
    ) -> list[SubjectObservation]:
        resolved = {
            policy.id: policy for context in expanded for policy in context.security_policies
        }
        observations: list[SubjectObservation] = []
        for context in contexts:
            for policy in context.security_policies:
                observations.append(self._rule(policy, resolved.get(policy.id, policy)))
            observations.extend(self._context_subjects(context))
        return observations

    # -- rules ---------------------------------------------------------------

    def _rule(self, policy: SecurityPolicy, resolved: SecurityPolicy) -> SubjectObservation:
        """The expanded values are what make the numbers real.

        ``ZAIN-MGMT address`` is one entry and 256 addresses, and the gap
        between those two numbers is the whole point of the row.
        """
        rows = [
            _row("Action", f"{policy.action}{' (disabled)' if policy.disabled else ''}"),
            _row("Source", self._span(resolved.sources), self._is_any(resolved.sources)),
            _row("Destination", self._span(resolved.destinations), self._is_any(resolved.destinations)),
            _row("Services", _listed(resolved.services, "not extracted")),
            _row("Logging", "on" if policy.logging_enabled else "off", not policy.logging_enabled),
        ]
        inspection = policy.inspection
        # Everything below is stated only where the platform states it. An
        # absent field is not an absent control, and a blank row would read as
        # one.
        if inspection.enabled is not None:
            rows.append(_row("Security profiles", "applied" if inspection.enabled else "none applied", not inspection.enabled))
        if inspection.tls_inspection:
            rows.append(
                _row(
                    "TLS inspection",
                    _TLS_DEPTH.get(inspection.tls_inspection, inspection.tls_inspection),
                    inspection.tls_inspection == "certificate",
                )
            )
        if inspection.enabled is not None:
            for label, value in (
                ("Intrusion prevention", inspection.intrusion_prevention),
                ("Antivirus", inspection.antivirus),
                ("Application control", inspection.application_control),
            ):
                rows.append(_row(label, value or "none", not value))
        if inspection.source_nat is not None:
            rows.append(
                _row(
                    "Source NAT",
                    "off — the destination sees the original address"
                    if not inspection.source_nat
                    else "on — the original address is hidden from the destination",
                )
            )
        if inspection.expires is False:
            rows.append(_row("Expiry", "none set — the rule does not lapse"))
        if inspection.comment:
            rows.append(_row("Operator comment", inspection.comment))
        return SubjectObservation(
            subject_id=policy.id, subject_kind="rule", subject_name=policy.name, rows=rows
        )

    def _is_any(self, values: list[str]) -> bool:
        shapes = [address_shape(value) for value in values]
        return not shapes or any(shape.is_any for shape in shapes)

    def _span(self, values: list[str]) -> str:
        shapes = [address_shape(value) for value in values]
        if not shapes or any(shape.is_any for shape in shapes):
            return "unrestricted — any address"
        total = sum(shape.size for shape in shapes)
        hosts = [shape for shape in shapes if shape.kind == "host"]
        if len(hosts) == len(shapes):
            named = "1 named host" if len(shapes) == 1 else f"{len(shapes)} named hosts"
            return f"{named} — {total:,} address{'' if total == 1 else 'es'}"
        entries = "1 entry" if len(shapes) == 1 else f"{len(shapes)} entries"
        widest = max(shapes, key=lambda shape: shape.size)
        return f"{entries}, widest {widest.label} — {total:,} addresses"

    # -- everything else -----------------------------------------------------

    def _context_subjects(self, model: CommonFirewallModel) -> list[SubjectObservation]:
        scope = model.context_name or model.device_name or "default"
        output = [
            self._device(model, scope),
            self._rulebase(model, scope),
            self._management(model),
            self._snmp(model),
            self._aaa(model),
            self._logging(model),
            self._ospf(model),
            self._vpn_crypto(model),
            self._address_objects(model, scope),
        ]
        output.extend(self._interface(item) for item in model.interfaces)
        output.extend(self._service_object(item) for item in model.service_objects)
        output.extend(self._route(item) for item in model.routes)
        output.extend(self._account(item) for item in model.local_users)
        return [item for item in output if item and item.rows]

    def _device(self, model: CommonFirewallModel, scope: str) -> SubjectObservation:
        settings = model.system_settings
        rows = [
            _row("Platform", f"{model.os_name or model.vendor} {model.os_version or '(version not extracted)'}"),
            _row("Hostname", settings.hostname or "not configured", not settings.hostname),
            _row("Admin idle timeout", f"{settings.admin_timeout_minutes} minutes" if settings.admin_timeout_minutes is not None else "not stated in the export", settings.admin_timeout_minutes is None),
            _row("Password expiry", f"{settings.password_expiry_days} days" if settings.password_expiry_days is not None else "not stated in the export"),
            _row("Expiry warning", f"{settings.password_expiry_warning_days} days" if settings.password_expiry_warning_days is not None else "not stated in the export"),
            _row("Pre-login banner", "configured" if settings.pre_login_banner else "not configured", not settings.pre_login_banner),
            _row("Post-login banner", "configured" if settings.post_login_banner else "not configured", not settings.post_login_banner),
            _row("High availability", f"enabled ({model.high_availability.mode or 'mode not stated'})" if model.high_availability.enabled else "not detected"),
            _row("Local accounts", len(model.local_users)),
        ]
        if settings.admin_lines_without_timeout:
            rows.append(_row("Lines with no timeout", _listed(settings.admin_lines_without_timeout), True))
        return SubjectObservation(subject_id="system_settings", subject_kind="device", subject_name=scope, rows=rows)

    def _rulebase(self, model: CommonFirewallModel, scope: str) -> SubjectObservation:
        policies = model.security_policies
        if not policies:
            return SubjectObservation(
                subject_id="security_policies",
                subject_kind="rulebase",
                subject_name=scope,
                rows=[_row("Rules extracted", "none", True)],
            )
        allow = [item for item in policies if item.action == "allow"]
        disabled = [item for item in policies if item.disabled]
        unlogged = [item for item in policies if not item.logging_enabled and not item.disabled]
        no_av = [item for item in allow if item.inspection.enabled and not item.inspection.antivirus]
        rows = [
            _row("Rules extracted", len(policies)),
            _row("Allow / deny", f"{len(allow)} allow, {len(policies) - len(allow)} deny"),
            _row("Disabled", len(disabled)),
            _row("Without logging", len(unlogged), bool(unlogged)),
            _row("Last rule", f'"{sorted(policies, key=lambda item: item.order_key())[-1].name}"'),
        ]
        if no_av:
            rows.append(_row("Allow rules with no antivirus profile", len(no_av), True))
        return SubjectObservation(subject_id="security_policies", subject_kind="rulebase", subject_name=scope, rows=rows)

    def _management(self, model: CommonFirewallModel) -> SubjectObservation:
        services = sorted({str(item).lower() for item in model.management_services})
        cleartext = sorted({"telnet", "http", "ftp", "tftp"}.intersection(services))
        exposing = [item.name for item in model.interfaces if item.management_services]
        rows = [
            _row("Services enabled", _listed(services), bool(cleartext)),
            _row("Cleartext among them", _listed(cleartext), bool(cleartext)),
            _row("Interfaces offering management", _listed(exposing)),
            _row("Permitted sources", _listed(model.management_access.allowed_sources, "not restricted in the export"), not model.management_access.allowed_sources),
        ]
        if model.management_access.subnet_sources:
            rows.append(_row("Sources broader than a host", _listed(model.management_access.subnet_sources), True))
        return SubjectObservation(subject_id="management_services", subject_kind="management", subject_name="Management plane", rows=rows)

    def _snmp(self, model: CommonFirewallModel) -> SubjectObservation | None:
        snmp = model.snmp
        if not (snmp.enabled or snmp.versions or snmp.communities):
            return None
        legacy = sorted({item for item in snmp.versions if item.lower() in {"v1", "v2c", "1", "2c"}})
        rows = [
            _row("Enabled", "yes" if snmp.enabled else "no"),
            _row("Versions", _listed(snmp.versions, "not stated")),
            _row("Legacy versions", _listed(legacy), bool(legacy)),
            _row("Communities defined", len(snmp.communities), bool(snmp.communities)),
            _row("Views restricting access", _listed(snmp.views, "none"), not snmp.views),
            _row("Source restriction", _listed(snmp.access_lists, "none"), not snmp.access_lists),
        ]
        if snmp.v3_targets_without_privacy:
            rows.append(_row("v3 users without privacy", _listed(snmp.v3_targets_without_privacy), True))
        return SubjectObservation(subject_id="snmp", subject_kind="snmp", subject_name="SNMP", rows=rows)

    def _aaa(self, model: CommonFirewallModel) -> SubjectObservation:
        aaa = model.aaa
        central = aaa.radius_servers or aaa.tacacs_servers
        # With a whole-export reading, an empty list here means "not in this
        # context", not "none on the device" -- the servers are in another VDOM.
        elsewhere = "none in this context" if aaa.central_auth else "none"
        rows = [
            _row("RADIUS servers", _listed(aaa.radius_servers, elsewhere)),
            _row("TACACS+ servers", _listed(aaa.tacacs_servers, elsewhere)),
            _row("Methods", _listed(aaa.authentication_methods, "not stated")),
        ]
        if aaa.central_auth:
            # Read across the whole export, so it outranks this context's own
            # server list -- which is empty in `config global` on a multi-VDOM
            # FortiGate whose servers are in the management VDOM.
            required = [p for p in aaa.central_auth if p.required]
            if all(p.status == "enabled" for p in aaa.central_auth):
                verdict = "yes — fully enabled"
            elif any(p.status == "enabled" for p in required):
                verdict = "partially enabled"
            else:
                verdict = "no — accounts are local only"
            rows.append(_row("Centralized", verdict, verdict != "yes — fully enabled"))
            for p in aaa.central_auth:
                where = f" (line {p.line_number})" if p.line_number else ""
                label = {"enabled": "enabled", "missing": "not found", "weak": "weak"}.get(p.status, p.status)
                rows.append(_row(p.label, f"{label}{where}", p.status != "enabled"))
        else:
            rows.append(_row("Centralized", "yes" if central else "no — accounts are local only", not central))
        rows.append(_row("Local accounts", len(model.local_users)))
        return SubjectObservation(subject_id="aaa", subject_kind="aaa", subject_name="Authentication", rows=rows)

    def _logging(self, model: CommonFirewallModel) -> SubjectObservation:
        logging = model.logging
        return SubjectObservation(
            subject_id="logging",
            subject_kind="logging",
            subject_name="Logging",
            rows=[
                _row("Enabled", "yes" if logging.enabled else "not confirmed", not logging.enabled),
                _row("Destinations", _listed(logging.destinations, "none extracted"), not logging.destinations),
                _row("Rules logging traffic", f"{len([item for item in model.security_policies if item.logging_enabled])} of {len(model.security_policies)}"),
            ],
        )

    def _ospf(self, model: CommonFirewallModel) -> SubjectObservation | None:
        ospf = model.ospf
        if not ospf.enabled:
            return None
        return SubjectObservation(
            subject_id="ospf",
            subject_kind="routing",
            subject_name="OSPF",
            rows=[
                _row("Instances", _listed(ospf.instances)),
                _row("Declared LSA maximum", ospf.lsa_limit_declared if ospf.lsa_limit_declared is not None else "none"),
                _row(
                    "Limit in force",
                    ospf.lsa_limit if ospf.lsa_limit is not None else "no — the declared maximum is not applied",
                    ospf.lsa_limit is None,
                ),
            ],
        )

    def _vpn_crypto(self, model: CommonFirewallModel) -> SubjectObservation | None:
        if not model.vpn_configuration:
            return None
        crypto = model.vpn_crypto
        tunnels = model.vpn_configuration
        enabled = [item for item in tunnels if item.enabled]
        rows = [
            _row("Tunnels", f"{len(tunnels)} defined, {len(enabled)} enabled", not enabled),
            _row("IKE version", crypto.ike_version or "not stated"),
            _row("Phase 1", " / ".join(filter(None, [crypto.phase1_encryption, crypto.phase1_hash, f"DH {crypto.phase1_dh_group}" if crypto.phase1_dh_group else None])) or "not stated"),
            _row("Phase 1 lifetime", f"{crypto.phase1_lifetime_seconds} seconds" if crypto.phase1_lifetime_seconds else "not stated"),
            _row("Phase 2", " / ".join(filter(None, [crypto.phase2_encryption, crypto.phase2_hash, f"DH {crypto.phase2_dh_group}" if crypto.phase2_dh_group else None])) or "not stated"),
            _row("Perfect forward secrecy", {True: "on", False: "off", None: "not stated"}[crypto.pfs_enabled], crypto.pfs_enabled is False),
            _row("Tunnels without a peer", _listed([item.name for item in tunnels if not item.peer], "none")),
        ]
        if crypto.split_tunnel_enabled is not None:
            rows.append(_row("Split tunnelling", "on" if crypto.split_tunnel_enabled else "off", bool(crypto.split_tunnel_enabled)))
        return SubjectObservation(subject_id="vpn_crypto", subject_kind="vpn", subject_name="VPN cryptography", rows=rows)

    def _address_objects(self, model: CommonFirewallModel, scope: str) -> SubjectObservation:
        return SubjectObservation(
            subject_id="address_objects",
            subject_kind="objects",
            subject_name=f"Address objects ({scope})",
            rows=[
                _row("Address objects", len(model.address_objects)),
                _row("Groups", len(model.object_groups)),
                _row("Service objects", len(model.service_objects)),
                _row("Rules referencing objects", len(model.security_policies)),
            ],
        )

    def _interface(self, interface) -> SubjectObservation:
        rows = [
            _row("State", "enabled" if interface.enabled else "disabled"),
            _row("Type", interface.interface_type or "not stated"),
            _row("Address", interface.ip_address or "none extracted", not interface.ip_address and interface.enabled),
            _row("Networks", _listed(interface.network_prefixes, "none derived")),
            _row("Zone", interface.zone or "none assigned", not interface.zone and interface.enabled),
        ]
        if interface.vlan_id is not None:
            rows.append(_row("VLAN", interface.vlan_id))
        if interface.parent_interface:
            rows.append(_row("Parent", interface.parent_interface))
        services = sorted({str(item).lower() for item in interface.management_services})
        if services:
            cleartext = sorted({"telnet", "http"}.intersection(services))
            rows.append(_row("Management services", _listed(services), bool(cleartext)))
        if interface.switchport_mode:
            rows.append(_row("Switchport mode", interface.switchport_mode))
            rows.append(_row("BPDU guard", "on" if interface.bpdu_guard_enabled else "off", not interface.bpdu_guard_enabled))
            rows.append(_row("Port security", "on" if interface.port_security_enabled else "off", not interface.port_security_enabled))
        return SubjectObservation(
            subject_id=f"interfaces.{interface.name}",
            subject_kind="interface",
            subject_name=interface.name,
            rows=rows,
        )

    def _service_object(self, service) -> SubjectObservation:
        port = service.port or "no port restriction"
        return SubjectObservation(
            subject_id=f"service_objects.{service.name}",
            subject_kind="service",
            subject_name=service.name,
            rows=[
                _row("Protocol", service.protocol or "not stated"),
                _row("Ports", port, not service.port),
                _row("Name suggests", service.name),
            ],
        )

    def _route(self, route) -> SubjectObservation:
        default = route.destination.strip() in {"0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0", "default"}
        return SubjectObservation(
            subject_id=f"routes.{route.destination}",
            subject_kind="route",
            subject_name=route.destination,
            rows=[
                _row("Destination", f"{route.destination}{' — the default route' if default else ''}"),
                _row("Gateway", route.gateway or "not stated"),
                _row("Egress interface", route.interface or "not stated — the path depends on recursive lookup", not route.interface),
            ],
        )

    def _account(self, user) -> SubjectObservation:
        return SubjectObservation(
            subject_id=f"local_users.{user.name}",
            subject_kind="account",
            subject_name=user.name,
            rows=[
                _row("Authenticates by", user.authentication),
                _row("Local password", "configured" if user.password_set else "none configured", user.authentication == "local" and not user.password_set),
                _row("Stored as", user.password_hash_type or "not stated in the export"),
                _row("Privilege", user.privilege or "not stated"),
            ],
        )


def observation_for(location: str, observations: list[SubjectObservation]) -> SubjectObservation | None:
    """The observation whose subject best matches an evidence location.

    Evidence is often more specific than the subject --
    ``interfaces.port10.management_services`` against ``interfaces.port10``, or
    ``system_settings.admin_timeout_minutes`` against ``system_settings`` -- so
    the longest matching prefix wins.
    """
    best: SubjectObservation | None = None
    for item in observations:
        if location == item.subject_id or location.startswith(f"{item.subject_id}."):
            if best is None or len(item.subject_id) > len(best.subject_id):
                best = item
    return best
