"""SNMP versions, communities and restrictions."""

from frr.application.checks.base import DeterministicCheck, _join, service_statements
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


class WeakSnmpManagementCheck(DeterministicCheck):
    """Clear-text SNMP: a v1/v2c version in use, or a community string set.

    This fired on the *presence* of SNMP alone.  Measured across the export
    corpus, 38 of the 148 devices running SNMP were reported as using it in
    clear text while their export said the opposite -- a FortiGate with an
    empty ``config system snmp community`` block and a v3 user at ``set
    security-level auth-priv``, an IOS switch whose only statements are
    ``snmp-server group Auth v3 priv`` and ``snmp-server host ... version 3
    priv``.  Both the version and the community strings are parsed, and they
    decide it.

    What makes SNMP clear-text is the community string, not the service: v1
    and v2c send it with every poll, and a community configured on a device
    that also speaks v3 still leaves the v1/v2c path open.  A v3-only device
    has no community to send, so it is not this finding.  Whether its
    monitoring access is otherwise restricted is ``FRR-SNMP-001``, and where
    the export does not settle the version that control raises it for manual
    validation rather than this one asserting a version it never read.
    """

    id = "FRR-MGMT-002"
    scope = "device"

    #: The line that carries a community string, per vendor form, most
    #: specific first.  A community is the proof; a host line is not, because
    #: `snmp-server host ... version 3 priv` is one too.
    _COMMUNITY_STATEMENTS = [
        "snmp-server community",
        "config system snmp community",
        "set snmp community",
        "snmp community",
        "set community",
    ]

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        snmp = model.snmp
        reachable = "snmp" in {service.lower() for service in model.management_services}
        if not reachable and not snmp.enabled:
            return []

        versions = {version.lower() for version in snmp.versions}
        clear_versions = sorted(versions & {"v1", "v2c"})
        if not clear_versions and not snmp.communities:
            # Either v3 only, or the export names no version at all.  Neither
            # is evidence of a community string crossing the network.
            return []

        measured: list[str] = []
        anchors: list[str] = []
        if snmp.communities:
            named = _join(sorted(snmp.communities))
            noun = "community string" if len(snmp.communities) == 1 else "community strings"
            measured.append(f"{len(snmp.communities)} {noun} configured ({named})")
            anchors.extend(self._COMMUNITY_STATEMENTS)
        if clear_versions:
            measured.append(f"{_join([version for version in clear_versions])} enabled")
            anchors.extend(["snmp-server host", "set snmp-v1-v2c", "set snmpv2c"])
        anchors.extend(service_statements("snmp"))

        return [
            self.finding(
                finding_id=self.id,
                target_values={
                    "description": (
                        f"SNMP is reachable on this device with {_join(measured)}. "
                        "A v1 or v2c community string is sent unencrypted with every "
                        "poll and every response, so anyone able to observe the "
                        "management traffic can capture it and replay it to read the "
                        "device configuration, its interfaces and its routing table."
                    )
                },
                evidence=[
                    Evidence(
                        location="snmp",
                        detail="; ".join(measured),
                        config_anchor=anchors,
                    )
                ],
            )
        ]


class SnmpV3WithoutPrivacyCheck(DeterministicCheck):
    """Report a v3 trap or inform target that negotiates below ``priv``."""

    id = "FRR-SNMP-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.snmp.v3_targets_without_privacy:
            return []
        targets = ", ".join(model.snmp.v3_targets_without_privacy)
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="snmp.v3_targets_without_privacy",
                        detail=f"SNMPv3 targets below the priv security level: {targets}.  "
                        "The notification is sent in clear text, so anything it carries -- "
                        "interface names, addresses, and the fact of the event -- is readable "
                        "on the path to the manager.",
                    )
                ],
            )
        ]


class SnmpFileTransferUnrestrictedCheck(DeterministicCheck):
    id = "FRR-SNMP-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.snmp.enabled:
            return []
        if model.snmp.file_transfer_restricted or not model.snmp.file_transfer_control_exported:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="snmp.file_transfer_restricted",
                        detail="SNMP is enabled and no 'snmp-server tftp-server-list' limits "
                        "the servers the device will copy configuration to or from over SNMP.",
                    )
                ],
            )
        ]


class SnmpV3RestrictionCheck(DeterministicCheck):
    """Whether SNMP access is confined to v3 with a restricted view.

    Clear-text SNMP belongs to ``FRR-MGMT-002``, which proves it from the
    community string or the version.  This control used to report that same
    condition first, so a device with a v2c community raised two findings
    saying one thing.  It now answers only what the other does not: the
    export confirms neither a v3 user nor a view restriction, which is a
    question for the assessor rather than a measured weakness.
    """

    id = "FRR-SNMP-001"
    #: SNMP is a chassis service -- FortiOS configures it under `config
    #: global`, outside every VDOM.  Without this the check ran against each
    #: VDOM model, whose SNMP settings are empty because they live in the
    #: global block, and a device with a v3 user and three views raised
    #: "SNMPv3 with view restriction was not confirmed" five times.
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        # A device that answers SNMP is in scope even where the export carried
        # no SNMP block to parse.  Keying this on `snmp.enabled` alone meant an
        # interface with `set allowaccess ... snmp` and nothing else said about
        # it produced no SNMP finding at all -- neither a weakness nor a
        # question -- which reads as a device that was checked and passed.
        if not model.snmp.enabled and "snmp" not in {
            service.lower() for service in model.management_services
        }:
            return []
        versions = {version.lower() for version in model.snmp.versions}
        if "v1" in versions or "v2c" in versions or model.snmp.communities:
            # Reported as clear-text SNMP by FRR-MGMT-002, with the community
            # string or the version as its proof.
            return []
        if "v3" not in versions or not model.snmp.views:
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[Evidence(location="snmp", detail="SNMPv3 with view restriction was not confirmed")],
                )
            ]
        return []


class DefaultSnmpCommunityCheck(DeterministicCheck):
    """An SNMP community left at a well-known default."""

    id = "FRR-SNMP-004"
    scope = "device"
    DEFAULTS = frozenset({"public", "private", "cisco", "community", "admin", "snmp", "snmpd", "default"})

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        # SonicOS keeps `public` as the community value with SNMP switched off;
        # a default on a disabled service exposes nothing.
        if not self.enabled or not model.snmp.enabled:
            return []
        defaults = sorted(
            {
                community.strip().strip('"')
                for community in model.snmp.communities
                if community.strip().strip('"').lower() in self.DEFAULTS
            }
        )
        return [
            self.finding(
                finding_id=f"{self.id}:{community}",
                evidence=[
                    Evidence(
                        location="snmp.communities",
                        detail=f"SNMP community '{community}' is a well-known default that scanners try first.",
                        config_anchor=[
                            "snmp-server community", "snmp-server host",
                            "config system snmp community > set name", "set name", "<community>",
                        ],
                    )
                ],
                title_values={"community": community},
            )
            for community in defaults
        ]
