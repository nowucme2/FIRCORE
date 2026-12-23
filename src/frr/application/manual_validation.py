"""Assessor work instructions for the controls a configuration file cannot settle.

A manual-validation item is not a softer finding. It is a statement that the
export does not contain the evidence either way, and that somebody has to go to
the device. That only helps if the task says *why* the file is insufficient,
*what command* answers it on the platform in front of them, and *what result*
counts as a pass -- otherwise "review the affected device" is the whole
instruction and the item sits open until the report is delivered.

Templates are keyed on the control ID first, because that is exact. The keyword
table is the fallback for controls that have no entry yet.
"""

import re
from dataclasses import dataclass, field

from frr.domain.findings import ExplainedFinding, ManualValidationTask


@dataclass(frozen=True)
class ValidationTemplate:
    #: One sentence on why the configuration file cannot answer this. It is the
    #: part an assessor is owed: without it the task looks like the tool simply
    #: failed to parse something.
    why: str
    steps: list[str]
    evidence: list[str]
    pass_criteria: str
    fail_criteria: str
    #: Platform commands that settle the question, as ``vendor: command``.
    commands: dict[str, str] = field(default_factory=dict)


_GENERIC = ValidationTemplate(
    why=(
        "The export does not carry the setting, or carries it in a form that does not show "
        "whether the approved standard is met."
    ),
    steps=[
        "Open the affected device, VDOM or context named in the item list.",
        "Locate the setting this control covers and record its configured value.",
        "Compare the value against the approved organizational standard.",
        "Capture the command output or GUI screenshot as evidence, and set the item status.",
    ],
    evidence=[
        "Command output or GUI screenshot showing the configured value",
        "The approved security standard, or the signed exception if one exists",
    ],
    pass_criteria="The control is configured in line with the approved standard, and the evidence shows it.",
    fail_criteria="The control is absent, deviates from the approved standard, or cannot be evidenced.",
)


#: Keyed on control ID. Exact, and it does not break when a title is reworded.
BY_CONTROL: dict[str, ValidationTemplate] = {
    # ----- Tier 3 (2026-10-01): controls outside any configuration ----------
    "FRR-REVIEW-001": ValidationTemplate(
        why="A rule review is a process with a date and a reviewer; neither is stored in the firewall configuration.",
        steps=[
            "Ask for the record of the most recent firewall rule-set review.",
            "Check it is dated within the last six months and names the reviewer and approver.",
            "Check it covered this device and context, and that the changes it raised were made or tracked.",
        ],
        evidence=["The review record (minutes, ticket or report) with date, reviewer and scope", "Tickets for the changes it raised"],
        pass_criteria="A review of this rule set completed in the last six months, with its outcome recorded.",
        fail_criteria="No review in six months, or a review that did not cover this device or record its outcome.",
    ),
    "FRR-FIRMWARE-001": ValidationTemplate(
        why="The configuration names the software version, not the integrity of the image on flash.",
        steps=[
            "Run the platform's image verification command and note the hash.",
            "Compare it with the hash the vendor publishes for that exact build.",
            "Confirm image signature verification is enabled where the platform supports it.",
        ],
        evidence=["Command output showing the image hash", "The vendor's published hash for that build"],
        pass_criteria="The image hash matches the vendor's published value.",
        fail_criteria="The hash differs, cannot be produced, or the build is not a vendor release.",
        commands={
            "Cisco ASA": "verify /sha-512 disk0:/<image.SPA>  ;  show software authenticity running",
            "Cisco FTD": "show version  (compare the build with the Cisco download page checksum)",
            "Fortinet FortiOS": "get system status  (compare the build's image checksum on the Fortinet support portal)",
            "Palo Alto PAN-OS": "show system info  ;  request system software info",
            "Juniper Junos": "show version  ;  file checksum sha-256 /var/tmp/<image.tgz>",
        },
    ),
    "FRR-ADMIN-006": ValidationTemplate(
        why="The export lists local accounts but not which one is the emergency account, where its password is kept or who is alerted when it is used.",
        steps=[
            "Identify the designated emergency (break-glass) account among the local accounts listed.",
            "Confirm its password is held in a vault or sealed envelope with access logged.",
            "Confirm a log alert fires on every login by that account, and the password is rotated after use.",
            "Confirm every other local administrator is removed or justified.",
        ],
        evidence=["The emergency-access procedure", "Vault record for the account", "The alert rule that fires on its use"],
        pass_criteria="One documented, vaulted, monitored emergency account; no unexplained local administrators.",
        fail_criteria="Several local administrators in routine use, or the emergency account is not vaulted or not alerted.",
        commands={
            "Cisco ASA": "show running-config username",
            "Fortinet FortiOS": "show system admin",
            "Palo Alto PAN-OS": "show mgt-config users",
            "Juniper Junos": "show configuration system login",
        },
    ),
    "FRR-MGMT-012": ValidationTemplate(
        why="The SSH host key is generated on the device and is never written to the configuration export.",
        steps=["Display the SSH host key on the device and note its type and size."],
        evidence=["Command output showing the key type and modulus size"],
        pass_criteria="RSA 2048 bits or more, or ECDSA / Ed25519.",
        fail_criteria="RSA below 2048 bits.",
        commands={
            "Any (from an admin host)": "ssh-keyscan -t rsa,ecdsa,ed25519 <management-ip> | ssh-keygen -lf -",
            "Cisco ASA": "show crypto key mypubkey rsa  (modulus size)",
        },
    ),
    "FRR-SCOPE-002": ValidationTemplate(
        why="Firewall rules show intended isolation; only a test from outside the cardholder data environment shows the isolation holds.",
        steps=[
            "Ask for the most recent segmentation penetration test and its scope.",
            "Check it is within 12 months (6 for service providers) and after the last significant change.",
            "Check it tested from every out-of-scope segment toward the segments listed here, and that findings were closed.",
        ],
        evidence=["The segmentation test report with date, scope and results", "Evidence that its findings were remediated"],
        pass_criteria="A current segmentation test covering these segments shows no path into the cardholder data environment.",
        fail_criteria="No current test, a test that did not cover these segments, or open findings.",
    ),
    "FRR-VPN-003": ValidationTemplate(
        why=(
            "Every extracted tunnel is disabled, but disabling a tunnel does not withdraw the "
            "proposal set. IKE proposals are offered by the responder to any peer that negotiates, "
            "and SSL-VPN settings apply the moment the service is switched on. The configuration "
            "file cannot show whether the listener is running."
        ),
        steps=[
            "Confirm on the device whether the IKE and SSL-VPN listeners are actually running.",
            "If a listener is up, treat the cryptographic deviation as a live finding and remediate the proposal set.",
            "If no listener is up, check whether the weak proposal is still referenced by any other tunnel, template or profile before accepting it as dormant.",
            "Record which tunnels exist, which are administratively down, and whether UDP/500 and UDP/4500 answer on the external interface.",
        ],
        evidence=[
            "Listener status output from the commands below",
            "The full proposal/profile definition, showing which tunnels reference it",
            "External port check for UDP/500 and UDP/4500, taken from outside the boundary",
        ],
        pass_criteria=(
            "No IKE or SSL-VPN listener is running and the weak proposal is referenced by no enabled "
            "tunnel, template or profile."
        ),
        fail_criteria=(
            "A listener is running, or the proposal set is still referenced by an enabled tunnel or a "
            "shared template — in which case the cryptographic deviation is live."
        ),
        commands={
            "FortiOS": "get vpn ike gateway; diagnose vpn tunnel list; get vpn ssl settings",
            "Cisco ASA": "show crypto isakmp sa; show crypto ikev2 sa; show running-config crypto",
            "Cisco IOS": "show crypto isakmp policy; show crypto session",
            "PAN-OS": "show vpn ike-sa; show vpn gateway",
            "Sophos": "Verify under VPN > IPsec connections and VPN > SSL VPN whether any connection is active",
        },
    ),
    "FRR-CERT-001": ValidationTemplate(
        why="The export carries the certificate but not a parsed expiry date, so validity cannot be asserted from the file.",
        steps=[
            "List the installed certificates on the device and record the notAfter date of each.",
            "Identify which services present each certificate (administration, SSL-VPN, inspection).",
            "Flag any certificate already expired or expiring inside the organization's renewal window.",
            "Confirm a renewal owner and date exist for each certificate still in service.",
        ],
        evidence=[
            "Certificate list with notAfter dates",
            "Mapping of certificate to the service that presents it",
            "Renewal schedule or ticket reference",
        ],
        pass_criteria="Every certificate in service is unexpired and inside the approved renewal window.",
        fail_criteria="A certificate in service is expired, expires inside the renewal window with no renewal scheduled, or cannot be enumerated.",
        commands={
            "FortiOS": "get vpn certificate local details",
            "Cisco ASA": "show crypto ca certificates",
            "PAN-OS": "show sslmgr-store config-certificate-info",
        },
    ),
    "FRR-SNMP-001": ValidationTemplate(
        why="The export shows SNMP is enabled but does not show the v3 user, its authentication and privacy protocols, or the view restriction applied to it.",
        steps=[
            "List the configured SNMP users and the version each one negotiates.",
            "For every v3 user, record the authentication protocol and the privacy (encryption) protocol.",
            "Confirm each user is bound to a read-only view that excludes configuration branches.",
            "Confirm SNMP is reachable only from the approved management network.",
        ],
        evidence=[
            "SNMP user and view configuration output",
            "The approved management source list",
            "Confirmation that no v1/v2c community remains enabled",
        ],
        pass_criteria="Only SNMPv3 is enabled, every user has both authentication and privacy configured, access is read-only through a restricted view, and sources are limited to the management network.",
        fail_criteria="v1/v2c is enabled, a v3 user lacks privacy, no view restriction is applied, or SNMP is reachable from beyond the management network.",
        commands={
            "FortiOS": "show system snmp sysinfo; show system snmp user",
            "Cisco IOS": "show snmp user; show snmp group; show running-config | include snmp-server",
            "Cisco ASA": "show running-config snmp-server",
        },
    ),
    "FRR-POLICY-019": ValidationTemplate(
        why=(
            "The rule is disabled, so it permits no traffic and is not an active exposure. What the "
            "file cannot show is whether it is retained deliberately, and whether re-enabling it is "
            "a change anybody would review."
        ),
        steps=[
            "Ask the rule owner whether the rule is still needed, or is a leftover from a migration or a temporary change.",
            "If it is not needed, remove it — a dormant rule is one toggle from live and rarely gets re-reviewed.",
            "If it is retained deliberately, correct the conditions listed in the finding now, while the rule is off.",
            "Confirm that re-enabling a rule is a change subject to review in this environment.",
        ],
        evidence=[
            "Rule owner's confirmation of intent",
            "Change record or ticket that introduced the rule",
            "Change-control procedure covering rule enablement",
        ],
        pass_criteria="The rule has been removed, or it is retained with the listed conditions corrected and its re-enablement subject to change review.",
        fail_criteria="The rule is retained uncorrected, or no owner can say why it exists.",
    ),
}


#: Fallback, matched against the finding title and description in order.
BY_KEYWORD: list[tuple[tuple[str, ...], ValidationTemplate]] = [
    (
        ("timeout",),
        ValidationTemplate(
            why="The export does not state the idle timeout, so the platform default may apply and the file does not say what that is on this release.",
            steps=[
                "Open the affected device or VDOM.",
                "Record the configured administrative and session idle timeouts, including the console line.",
                "Compare each against the approved organizational limit.",
                "Note any line that inherits a platform default rather than setting a value.",
            ],
            evidence=["Timeout configuration output", "Approved timeout policy"],
            pass_criteria="Every administrative access path has an explicit timeout within the approved limit.",
            fail_criteria="A timeout is missing, set to zero, exceeds the approved limit, or cannot be evidenced.",
            commands={
                "FortiOS": "show full-configuration system global | grep timeout",
                "Cisco ASA": "show running-config timeout; show running-config console timeout",
                "Cisco IOS": "show running-config | include exec-timeout",
                "PAN-OS": "Device > Setup > Management > Authentication Settings",
            },
        ),
    ),
    (
        ("logging",),
        ValidationTemplate(
            why="The export shows the logging configuration but not whether logs actually arrive at the collector or how long they are retained.",
            steps=[
                "Confirm policy-level and system logging are enabled on the affected device or VDOM.",
                "Confirm the configured destination matches the approved collector.",
                "Show a recent event for this device on the collector, proving delivery rather than intent.",
                "Record the retention period applied to that log source.",
            ],
            evidence=["Logging configuration output", "A recent event for this device on the collector", "Retention policy for that log source"],
            pass_criteria="Logging is enabled, delivery to the approved collector is demonstrated, and retention meets the standard.",
            fail_criteria="Logging is disabled, delivery cannot be demonstrated, or retention is shorter than required.",
            commands={
                "FortiOS": "show log syslogd setting; execute log display",
                "Cisco ASA": "show running-config logging; show logging",
                "Cisco IOS": "show running-config | include logging; show logging",
            },
        ),
    ),
    (
        ("aaa", "authentication", "password"),
        ValidationTemplate(
            why="The export does not show the identity provider's own controls — MFA enrolment, lockout and password rules enforced centrally rather than on the device.",
            steps=[
                "Record how administrators authenticate: local accounts, RADIUS/TACACS+, or an identity provider.",
                "Confirm MFA is enforced for administrative access, and capture the enrolment evidence.",
                "Check the password and lockout policy actually in force, including where it is enforced centrally.",
                "Confirm local break-glass accounts are limited, credentialed to standard, and monitored.",
            ],
            evidence=["AAA configuration output", "MFA enrolment or identity-provider policy evidence", "Approved authentication standard"],
            pass_criteria="Administrative authentication uses the approved method with MFA, and password/lockout controls meet the standard.",
            fail_criteria="MFA is absent, the password or lockout policy falls short, or break-glass accounts are unmanaged.",
            commands={
                "FortiOS": "show user radius; show user tacacs+; show system admin",
                "Cisco ASA": "show running-config aaa; show running-config username",
                "Cisco IOS": "show running-config | section aaa",
            },
        ),
    ),
    (
        ("ntp", "time synchron"),
        ValidationTemplate(
            why="The export names the time servers but cannot show whether the device is actually synchronized, which is what makes log timestamps admissible.",
            steps=[
                "Record the configured time sources and whether authentication is applied to them.",
                "Confirm the device is currently synchronized and note the offset.",
                "Confirm the sources are the organization's approved ones rather than public pools.",
            ],
            evidence=["NTP configuration and synchronization status", "Approved time-source list"],
            pass_criteria="The device is synchronized to approved sources, authenticated where the standard requires it.",
            fail_criteria="The device is unsynchronized, uses unapproved sources, or lacks required authentication.",
            commands={
                "FortiOS": "get system ntp; diagnose sys ntp status",
                "Cisco IOS": "show ntp associations; show ntp status",
                "Cisco ASA": "show ntp associations detail; show ntp status",
            },
        ),
    ),
    (
        ("high availability", "resilience"),
        ValidationTemplate(
            why="Whether this device is required to be redundant is an architectural decision the configuration file does not record.",
            steps=[
                "Confirm with the customer whether this device is required to be redundant.",
                "If it is, check the cluster configuration and the current health of every member.",
                "If it is not, record the approved exception and who signed it.",
            ],
            evidence=["HA/cluster configuration and member status", "Architecture document or signed exception"],
            pass_criteria="HA is configured and healthy, or a signed exception records that it is not required.",
            fail_criteria="HA is required but absent or degraded, and no approved exception exists.",
            commands={
                "FortiOS": "get system ha status; diagnose sys ha status",
                "Cisco ASA": "show failover",
            },
        ),
    ),
    (
        ("banner",),
        ValidationTemplate(
            why="The export does not carry the banner text, so whether the approved legal wording is displayed cannot be read from the file.",
            steps=[
                "Connect to each administrative access path (SSH, HTTPS, console) without logging in.",
                "Capture the banner displayed before and after authentication.",
                "Compare the wording against the approved legal text.",
            ],
            evidence=["Screenshot or session capture of the displayed banner", "Approved banner wording"],
            pass_criteria="The approved banner is displayed on every administrative access path, before login where required.",
            fail_criteria="A banner is missing on any access path, or the wording does not match the approved text.",
            commands={"FortiOS": "show system replacemsg admin pre_admin-disclaimer-text", "Cisco IOS": "show running-config | begin banner"},
        ),
    ),
    (
        ("management access", "source restriction", "secure management"),
        ValidationTemplate(
            why="The export shows the configured restriction but not what is reachable in practice once routing, NAT and upstream filtering are taken into account.",
            steps=[
                "List every interface offering administrative services and the sources permitted to reach each.",
                "Confirm cleartext services (Telnet, HTTP) are disabled on all of them.",
                "Confirm the permitted sources are the approved administrator networks, not a broad range.",
                "Verify from outside the management network that the services do not answer, without changing production configuration.",
            ],
            evidence=["Management interface and trusted-host configuration", "Approved administrator source list", "Result of the reachability check"],
            pass_criteria="Administrative services are encrypted and answer only to approved administrator networks.",
            fail_criteria="A cleartext service is enabled, or management answers from a broad or unapproved source range.",
            commands={
                "FortiOS": "show system interface | grep -f allowaccess; show system admin",
                "Cisco ASA": "show running-config http; show running-config ssh; show running-config telnet",
                "Cisco IOS": "show running-config | section line vty; show running-config | include access-class",
            },
        ),
    ),
]


class ManualValidationTaskBuilder:
    """Builds deterministic assessor instructions for evidence gaps."""

    def build(self, findings: list[ExplainedFinding]) -> list[ManualValidationTask]:
        tasks: list[ManualValidationTask] = []
        for finding in findings:
            if finding.assessment_status != "manual_validation":
                continue
            template = self._template(finding)
            tasks.append(
                ManualValidationTask(
                    id=f"MV-{finding.id}",
                    finding_id=finding.id,
                    title=finding.title,
                    device_name=finding.device_name,
                    context_name=finding.context_name,
                    why_manual=template.why,
                    instructions=template.steps,
                    evidence_required=template.evidence,
                    commands=self._commands_for(template.commands, finding),
                    pass_criteria=template.pass_criteria,
                    fail_criteria=template.fail_criteria,
                )
            )
        return tasks

    #: Vendor family in the device type -> how its command keys begin.
    _COMMAND_FAMILIES = {
        "cisco": ("cisco",),
        "firepower": ("cisco",),
        "fortinet": ("fortinet", "fortios"),
        "fortigate": ("fortinet", "fortios"),
        "palo": ("palo alto",),
        "pan-os": ("palo alto",),
        "juniper": ("juniper",),
        "junos": ("juniper",),
    }

    def _commands_for(self, commands: dict[str, str], finding: ExplainedFinding) -> list[str]:
        """This device's commands only; every vendor's where the device is not one of them.

        A Cisco FTD task listed FortiOS, PAN-OS and Junos commands beside its own.
        """
        hint = f"{finding.device_type or ''} {finding.context_type or ''}".lower()
        prefixes = next((value for key, value in self._COMMAND_FAMILIES.items() if key in hint), None)
        listed = [(vendor, command) for vendor, command in commands.items()]
        if prefixes:
            own = [(vendor, command) for vendor, command in listed if vendor.lower().startswith(prefixes)]
            if own:
                listed = own
        return [f"{vendor}: {command}" for vendor, command in listed]

    def _template(self, finding: ExplainedFinding) -> ValidationTemplate:
        control = self._control_id(finding.id)
        if control in BY_CONTROL:
            return BY_CONTROL[control]
        text = f"{finding.title} {finding.description}".lower()
        for keywords, template in BY_KEYWORD:
            if any(keyword in text for keyword in keywords):
                return template
        return _GENERIC

    @staticmethod
    def _control_id(finding_id: str) -> str:
        match = re.search(r"(FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*)", finding_id)
        return match.group(1) if match else finding_id
