"""How to fix a finding, written for the consultant who has to do it.

A finding carried one recommendation paragraph from the control catalog, and
the panel printed it twice -- as "What to do" and again as "Recommendation" --
beside an "executive summary" that repeated the title and a benchmark list that
was the same for every finding. On older reviews the paragraph was the generic
"Review the evidence, confirm business need, and remediate according to
approved firewall standards", which tells a consultant nothing.

A remediation plan answers the questions the person fixing it actually has:

* **action** -- one line: what to change;
* **business_risk** -- what can go wrong, in terms of this rule's zones,
  services and exposure, for the client who has to approve the change;
* **steps** -- the order to do it in safely, naming this rule;
* **where** -- the menu or command on this vendor;
* **verify** -- how to prove it is fixed;
* **caution** -- what can break.

Plans are fixed wording filled from the review model -- no model, the same
finding always gets the same plan -- and are built for every vendor FRR reads.
A control without a playbook gets a plan made from its own recommendation, so
every finding has one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from frr.application.flow_semantics import display_value
from frr.application.rule_positions import rule_ref
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy, is_ftd
from frr.domain.findings import (
    ComplianceMapping,
    ExplainedFinding,
    Reference,
    RemediationPlan,
    ReviewResult,
)

_CONTROL = re.compile(r"\b(?:FRR|AKIE)-[A-Z0-9]+(?:-[A-Z0-9]+)*?-(?:\d+|[A-Z]+)(?=:|$)|\bFRR-[A-Z]+-\d+")
_SIMPLE_CONTROL = re.compile(r"\bFRR-[A-Z]+-\d+\b")

# ----- where things are, per vendor -------------------------------------------
# Menu names from current releases (SFOS 20, FortiOS 7.4, PAN-OS 11, ASDM 7.x,
# Junos 22, FMC 7.x, Gaia R81, SonicOS 7, pfSense 2.7, OPNsense 24); they can
# differ slightly on other versions. Platforms administered from the CLI get
# the command instead.

_WHERE: dict[str, dict[str, str]] = {
    "sophos_firewall": {
        "rules": "Rules and policies › Firewall rules — rule {rule_ref}",
        "logs": "Log viewer › Firewall, filtered on firewall rule ID {seq}",
        "rule_logging": "Rules and policies › Firewall rules › {rule_ref} › “Log firewall traffic”",
        "admin_access": "Administration › Device access (services allowed per zone)",
        "admin_settings": "Administration › Admin and user settings (login security, session timeout)",
        "password": "Administration › Admin and user settings › Password complexity settings",
        "lockout": "Administration › Admin and user settings › Login security (block login after failed attempts)",
        "banner": "Administration › Admin and user settings › Login disclaimer settings",
        "aaa": "Authentication › Servers, then Authentication › Services (administrator authentication)",
        "snmp": "Administration › SNMP",
        "ntp": "Administration › Time",
        "syslog": "System services › Log settings (add a syslog server)",
        "ha": "System services › High availability",
        "vpn": "Profiles › IPsec profiles (encryption and hash), used by Site-to-site VPN › IPsec",
        "interfaces": "Network › Interfaces and Network › Zones",
        "routes": "Routing › Static routes",
        "objects": "Hosts and services › IP host / IP host group",
        "services": "Hosts and services › Services",
        "nat": "Rules and policies › NAT rules",
        "inspection": "the firewall rule’s Security features (Scan HTTP/FTP, IPS) and Rules and policies › SSL/TLS inspection rules",
        "firmware": "Backup & firmware › Firmware",
    },
    "fortinet_fortigate": {
        "rules": "Policy & Objects › Firewall Policy — policy ID {seq} ({rule})",
        "logs": "Log & Report › Forward Traffic, filtered on Policy ID {seq} (the policy list also shows hit counts)",
        "rule_logging": "Policy & Objects › Firewall Policy › policy {seq} › “Log Allowed Traffic: All Sessions”",
        "admin_access": "Network › Interfaces › (interface) › Administrative Access, and System › Administrators › Trusted Hosts",
        "admin_settings": "System › Settings › Administration Settings (Idle timeout)",
        "password": "System › Settings › Password Policy",
        "lockout": "CLI: config system global → set admin-lockout-threshold / admin-lockout-duration",
        "banner": "CLI: config system global → set pre-login-banner enable; text in System › Replacement Messages",
        "aaa": "User & Authentication › RADIUS Servers / LDAP Servers (TACACS+: config user tacacs+), then System › Administrators",
        "snmp": "System › SNMP",
        "ntp": "System › Settings › System Time",
        "syslog": "Log & Report › Log Settings (syslog: config log syslogd setting)",
        "ha": "System › HA",
        "vpn": "VPN › IPsec Tunnels › (tunnel) › Phase 1 / Phase 2 proposals",
        "interfaces": "Network › Interfaces",
        "routes": "Network › Static Routes (OSPF: Network › OSPF)",
        "objects": "Policy & Objects › Addresses",
        "services": "Policy & Objects › Services",
        "nat": "Policy & Objects › Virtual IPs / Central SNAT",
        "inspection": "Security Profiles › AntiVirus and › SSL/SSH Inspection, applied on the firewall policy",
        "firmware": "System › Firmware & Registration",
    },
    "palo_alto_networks": {
        "rules": "Policies › Security — rule {rule_ref}",
        "logs": "Monitor › Logs › Traffic with filter ( rule eq '{rule}' ); Policies › Security shows rule usage",
        "rule_logging": "Policies › Security › {rule_ref} › Actions › “Log at Session End”",
        "admin_access": "Device › Setup › Interfaces › Management (Permitted IP Addresses) and Network › Network Profiles › Interface Mgmt",
        "admin_settings": "Device › Setup › Management › Authentication Settings (Idle Timeout)",
        "password": "Device › Setup › Management › Minimum Password Complexity",
        "lockout": "Device › Authentication Profile › Advanced (Failed Attempts, Lockout Time)",
        "banner": "Device › Setup › Management › General Settings › Login Banner",
        "aaa": "Device › Server Profiles (RADIUS / TACACS+ / LDAP) and Device › Authentication Profile",
        "snmp": "Device › Setup › Operations › SNMP Setup",
        "ntp": "Device › Setup › Services › NTP",
        "syslog": "Device › Server Profiles › Syslog, then Device › Log Settings",
        "ha": "Device › High Availability",
        "vpn": "Network › Network Profiles › IKE Crypto and IPSec Crypto",
        "interfaces": "Network › Interfaces and Network › Zones",
        "routes": "Network › Virtual Routers › (router) › Static Routes",
        "objects": "Objects › Addresses",
        "services": "Objects › Services",
        "nat": "Policies › NAT",
        "inspection": "Objects › Security Profiles › Antivirus (on the rule’s Actions tab) and Policies › Decryption",
        "firmware": "Device › Software",
    },
    "cisco_asa": {
        "rules": "ASDM: Configuration › Firewall › Access Rules; CLI: access-list {rulebase} (line {seq})",
        "logs": "CLI: show access-list {rulebase} (hit counts per line); ASDM: Monitoring › Logging",
        "rule_logging": "CLI: add the log keyword to the access-list {rulebase} line",
        "admin_access": "ASDM: Configuration › Device Management › Management Access › ASDM/HTTPS/Telnet/SSH; CLI: ssh / http <network> <mask> <interface>",
        "admin_settings": "CLI: ssh timeout 10, console timeout 10, http server idle-timeout 10",
        "password": "ASDM: Configuration › Device Management › Users/AAA › Password Policy; CLI: password-policy …",
        "lockout": "CLI: aaa local authentication attempts max-fail 5",
        "banner": "CLI: banner login <text> (and banner motd / banner asdm)",
        "aaa": "ASDM: Configuration › Device Management › Users/AAA › AAA Server Groups and AAA Access",
        "snmp": "ASDM: Configuration › Device Management › Management Access › SNMP",
        "ntp": "ASDM: Configuration › Device Setup › System Time › NTP",
        "syslog": "ASDM: Configuration › Device Management › Logging › Syslog Servers; CLI: logging host <interface> <ip>",
        "ha": "ASDM: Configuration › Device Management › High Availability and Scalability › Failover",
        "vpn": "ASDM: Configuration › Site-to-Site VPN › Advanced › IKE Policies / IPsec Proposals",
        "interfaces": "ASDM: Configuration › Device Setup › Interface Settings › Interfaces",
        "routes": "ASDM: Configuration › Device Setup › Routing › Static Routes",
        "objects": "ASDM: Configuration › Firewall › Objects › Network Objects/Groups",
        "services": "ASDM: Configuration › Firewall › Objects › Service Objects/Groups",
        "nat": "ASDM: Configuration › Firewall › NAT Rules",
        "inspection": "ASDM: Configuration › Firewall › Service Policy Rules",
        "firmware": "ASDM: Tools › Upgrade Software; CLI: boot system disk0:/<image>",
    },
    "cisco_firepower": {
        "rules": "FMC: Policies › Access Control › (policy) — rule {rule_ref}",
        "logs": "FMC: Analysis › Connections › Events, filtered on the access control rule",
        "rule_logging": "FMC: the rule’s Logging tab › “Log at End of Connection”",
        "admin_access": "FMC: Devices › Platform Settings › SSH Access / HTTP Access",
        "admin_settings": "FMC: Devices › Platform Settings › Timeouts",
        "password": "FMC: System › Users › User Management (password strength)",
        "lockout": "FMC: System › Users (maximum failed logins)",
        "banner": "FMC: Devices › Platform Settings › Banner",
        "aaa": "FMC: Devices › Platform Settings › External Authentication",
        "snmp": "FMC: Devices › Platform Settings › SNMP",
        "ntp": "FMC: Devices › Platform Settings › Time Synchronization",
        "syslog": "FMC: Devices › Platform Settings › Syslog",
        "ha": "FMC: Devices › Device Management › Add › High Availability",
        "vpn": "FMC: Devices › VPN › Site To Site (IKE / IPsec proposals)",
        "interfaces": "FMC: Devices › Device Management › (device) › Interfaces",
        "routes": "FMC: Devices › Device Management › (device) › Routing",
        "objects": "FMC: Objects › Object Management",
        "services": "FMC: Objects › Object Management › Port",
        "nat": "FMC: Devices › NAT",
        "inspection": "FMC: the rule’s Inspection tab (File and Malware policy) and Policies › Decryption",
        "firmware": "FMC: System › Updates",
    },
    "juniper_srx": {
        "rules": "CLI: edit security policies from-zone {src_zone} to-zone {dst_zone} policy {rule}",
        "logs": "CLI: show security policies hit-count; traffic logs need then log session-close on the policy",
        "rule_logging": "CLI: set security policies from-zone {src_zone} to-zone {dst_zone} policy {rule} then log session-close",
        "admin_access": "CLI: system services, plus an input filter on lo0 limiting management sources",
        "admin_settings": "CLI: set system login class <class> idle-timeout 10",
        "password": "CLI: set system login password minimum-length / minimum-character-changes",
        "lockout": "CLI: set system login retry-options tries-before-disconnect 3 lockout-period 10",
        "banner": "CLI: set system login message \"…\"",
        "aaa": "CLI: set system radius-server / tacplus-server, and set system authentication-order",
        "snmp": "CLI: edit snmp v3",
        "ntp": "CLI: set system ntp server <ip>",
        "syslog": "CLI: set system syslog host <ip> any notice",
        "ha": "CLI: chassis cluster (set chassis cluster cluster-id … node …)",
        "vpn": "CLI: edit security ike proposal / security ipsec proposal",
        "interfaces": "CLI: security zones security-zone <zone> interfaces",
        "routes": "CLI: routing-options static",
        "objects": "CLI: security address-book",
        "services": "CLI: applications application",
        "nat": "CLI: security nat",
        "inspection": "CLI: the policy’s then permit application-services",
        "firmware": "CLI: request system software add <package>",
    },
    "check_point": {
        "rules": "SmartConsole › Security Policies › Access Control › Policy — rule {rule_ref}",
        "logs": "SmartConsole › Logs & Monitor, filtered on the rule",
        "rule_logging": "SmartConsole › the rule’s Track column › Log",
        "admin_access": "Gaia Portal › System Management › Host Access / Allowed Clients",
        "admin_settings": "Gaia Portal › User Management (session inactivity timeout)",
        "password": "Gaia Portal › User Management › Password Policy",
        "lockout": "Gaia Portal › User Management › Password Policy (deny access after failed attempts)",
        "banner": "Gaia Portal › System Management › Messages",
        "aaa": "Gaia Portal › User Management › Authentication Servers",
        "snmp": "Gaia Portal › System Management › SNMP",
        "ntp": "Gaia Portal › System Management › Time",
        "syslog": "Gaia Portal › System Management › System Logging",
        "ha": "SmartConsole › Gateways & Servers › ClusterXL",
        "vpn": "SmartConsole › the VPN community › Encryption",
        "interfaces": "Gaia Portal › Network Management › Network Interfaces",
        "routes": "Gaia Portal › Network Management › IPv4 Static Routes",
        "objects": "SmartConsole › Object Explorer",
        "services": "SmartConsole › Object Explorer › Services",
        "nat": "SmartConsole › Security Policies › Access Control › NAT",
        "inspection": "SmartConsole › Threat Prevention and HTTPS Inspection",
        "firmware": "Gaia Portal › Upgrades (CPUSE)",
    },
    "sonicwall": {
        "rules": "Policy › Rules and Policies › Access Rules — rule {rule_ref}",
        "logs": "Monitor › Logs › System Logs, filtered on the rule",
        "rule_logging": "the access rule’s Logging option",
        "admin_access": "Network › System › Interfaces › (interface) › Management, and Device › Settings › Administration",
        "admin_settings": "Device › Settings › Administration (log out after inactivity)",
        "password": "Device › Settings › Administration › Password",
        "lockout": "Device › Settings › Administration (enable administrator lockout)",
        "banner": "Device › Settings › Administration › Login banner",
        "aaa": "Device › Users › Settings (authentication method: RADIUS / LDAP)",
        "snmp": "Device › Settings › SNMP",
        "ntp": "Device › Settings › Time",
        "syslog": "Device › Log › Syslog",
        "ha": "Device › High Availability",
        "vpn": "Network › IPSec VPN › Rules and Settings › (policy) › Proposals",
        "interfaces": "Network › System › Interfaces",
        "routes": "Network › System › Routing",
        "objects": "Object › Match Objects › Addresses",
        "services": "Object › Match Objects › Services",
        "nat": "Policy › Rules and Policies › NAT Rules",
        "inspection": "Policy › Security Services (Gateway Anti-Virus, DPI-SSL)",
        "firmware": "Device › Settings › Firmware and Settings",
    },
    "pfsense": {
        "rules": "Firewall › Rules › (interface) — rule {rule_ref}",
        "logs": "Status › System Logs › Firewall (enable logging on the rule first)",
        "rule_logging": "Firewall › Rules › (interface) › edit rule › “Log packets that are handled by this rule”",
        "admin_access": "System › Advanced › Admin Access, and firewall rules on the management interface",
        "admin_settings": "System › User Manager › Settings (session timeout)",
        "password": "System › User Manager (enforce via the authentication server)",
        "lockout": "System › Advanced › Admin Access (login protection)",
        "banner": "System › Advanced › Admin Access (SSH banner via the shell)",
        "aaa": "System › User Manager › Authentication Servers",
        "snmp": "Services › SNMP",
        "ntp": "System › General Setup (time servers) and Services › NTP",
        "syslog": "Status › System Logs › Settings › Remote Logging",
        "ha": "System › High Avail. Sync (CARP)",
        "vpn": "VPN › IPsec › Tunnels › (phase 1 / phase 2)",
        "interfaces": "Interfaces › Assignments",
        "routes": "System › Routing › Static Routes",
        "objects": "Firewall › Aliases",
        "services": "Firewall › Aliases › Ports",
        "nat": "Firewall › NAT",
        "inspection": "Packages: Suricata / Snort",
        "firmware": "System › Update",
    },
    "opnsense": {
        "rules": "Firewall › Rules › (interface) — rule {rule_ref}",
        "logs": "Firewall › Log Files › Live View",
        "rule_logging": "Firewall › Rules › (interface) › edit rule › “Log packets that are handled by this rule”",
        "admin_access": "System › Settings › Administration (listen interfaces), and firewall rules on the management interface",
        "admin_settings": "System › Settings › Administration (session timeout)",
        "password": "System › Access › Servers (password policy for the local database)",
        "lockout": "System › Settings › Administration (login protection)",
        "banner": "System › Settings › Administration",
        "aaa": "System › Access › Servers",
        "snmp": "Services › Net-SNMP",
        "ntp": "Services › Network Time",
        "syslog": "System › Settings › Logging / targets",
        "ha": "System › High Availability",
        "vpn": "VPN › IPsec › Connections",
        "interfaces": "Interfaces › Assignments",
        "routes": "System › Routes › Configuration",
        "objects": "Firewall › Aliases",
        "services": "Firewall › Aliases",
        "nat": "Firewall › NAT",
        "inspection": "Services › Intrusion Detection",
        "firmware": "System › Firmware",
    },
    "cisco_ios": {
        "rules": "CLI: ip access-list extended {rulebase}",
        "logs": "CLI: show ip access-lists {rulebase} (match counts per line)",
        "rule_logging": "CLI: add the log keyword to the access-list line",
        "admin_access": "CLI: line vty 0 15 → access-class <acl> in; transport input ssh",
        "admin_settings": "CLI: line vty 0 15 → exec-timeout 10 0",
        "password": "CLI: security passwords min-length 12; aaa common-criteria policy",
        "lockout": "CLI: login block-for 300 attempts 5 within 60",
        "banner": "CLI: banner login ^…^",
        "aaa": "CLI: aaa new-model; aaa authentication login default group tacacs+ local",
        "snmp": "CLI: snmp-server group <name> v3 priv; snmp-server user … v3 auth sha … priv aes 256 …",
        "ntp": "CLI: ntp server <ip>",
        "syslog": "CLI: logging host <ip>",
        "ha": "CLI: HSRP/VRRP on the interfaces (standby / vrrp)",
        "vpn": "CLI: crypto ikev2 proposal / crypto ipsec transform-set",
        "interfaces": "CLI: interface <name> → shutdown for unused ports",
        "routes": "CLI: ip route",
        "objects": "CLI: object-group network",
        "services": "CLI: object-group service",
        "nat": "CLI: ip nat",
        "inspection": "CLI: zone-based firewall policy-map type inspect",
        "firmware": "CLI: boot system flash:<image>",
    },
}

_GENERIC_WHERE = {
    "rules": "the device’s firewall rule list — rule {rule_ref}",
    "logs": "the device’s traffic log, filtered on rule {rule_ref}",
    "rule_logging": "the logging option on rule {rule_ref}",
    "admin_access": "the device’s administrative access settings",
    "admin_settings": "the device’s administrator session settings",
    "password": "the device’s password policy settings",
    "lockout": "the device’s login security settings",
    "banner": "the device’s login banner setting",
    "aaa": "the device’s authentication server settings",
    "snmp": "the device’s SNMP settings",
    "ntp": "the device’s time settings",
    "syslog": "the device’s logging settings",
    "ha": "the device’s high-availability settings",
    "vpn": "the VPN tunnel’s encryption proposals",
    "interfaces": "the device’s interface settings",
    "routes": "the device’s routing settings",
    "objects": "the device’s address objects",
    "services": "the device’s service objects",
    "nat": "the device’s NAT rules",
    "inspection": "the security profiles applied on the rule",
    "firmware": "the device’s firmware settings",
}

_VENDOR_NAMES = {
    "sophos_firewall": "Sophos Firewall",
    "fortinet_fortigate": "FortiGate",
    "palo_alto_networks": "Palo Alto",
    "cisco_asa": "Cisco ASA",
    "cisco_firepower": "Cisco Firepower",
    "juniper_srx": "Juniper SRX",
    "check_point": "Check Point",
    "sonicwall": "SonicWall",
    "pfsense": "pfSense",
    "opnsense": "OPNsense",
    "cisco_ios": "Cisco IOS",
    "arista_eos": "Arista EOS",
    "huawei_vrp": "Huawei VRP",
    "aruba_switch": "Aruba / HPE switch",
    "juniper_junos": "Juniper Junos",
}

#: Documentation hosts that belong to one vendor. A reference to another
#: vendor's documentation is dropped from a finding: a Sophos finding listed
#: Fortinet's administration guide.
_VENDOR_DOC_HOSTS = {
    "fortinet.com": "fortinet_fortigate",
    "paloaltonetworks.com": "palo_alto_networks",
    "sophos.com": "sophos_firewall",
    "juniper.net": "juniper_srx",
    "arista.com": "arista_eos",
    "huawei.com": "huawei_vrp",
    "arubanetworks.com": "aruba_switch",
    "checkpoint.com": "check_point",
    "sonicwall.com": "sonicwall",
    "netgate.com": "pfsense",
    "opnsense.org": "opnsense",
}

_RESCAN = "Rescan the updated configuration in FICORE (Rescan tab): this finding should show as Resolved."


# ----- the facts a plan is written from -----------------------------------------


@dataclass
class _Facts:
    vendor: str
    finding: ExplainedFinding
    policy: SecurityPolicy | None
    context: CommonFirewallModel | None

    def _short(self, values: list[str], limit: int = 3, empty: str = "any") -> str:
        shown = [display_value(v) for v in values if str(v).strip()]
        if not shown:
            return empty
        text = ", ".join(shown[:limit])
        return text + (f" (+{len(shown) - limit} more)" if len(shown) > limit else "")

    def values(self) -> dict[str, str]:
        policy = self.policy
        finding = self.finding
        rule = policy.name if policy else ""
        seq = str(policy.sequence) if policy and policy.sequence is not None else (
            str(finding.policy_sequence) if finding.policy_sequence is not None else ""
        )
        # "#N" is the place in the list; the export's own number (the one
        # typed in "edit {seq}") is shown beside it where it differs.
        number = (
            rule_ref(policy.position, policy.sequence, inner=True) if policy is not None
            else rule_ref(finding.policy_position, finding.policy_sequence, inner=True)
        )
        rule_ref_text = f"“{rule}”" + (f" ({number})" if number and str(seq) not in rule else "") if rule else "this rule"
        exposure = ""
        if finding.risk and finding.risk.exposure == "internet":
            exposure = " — reachable from the internet"
        elif finding.risk and finding.risk.exposure == "untrusted":
            exposure = " — reachable from an untrusted zone"
        return {
            "rule": rule or "this rule",
            "rule_ref": rule_ref_text,
            "seq": seq or "?",
            "rulebase": (policy.rulebase_name if policy else finding.rulebase_name) or "the access list",
            "src_zone": self._short(policy.source_zones, empty="any zone") if policy else "the source zone",
            "dst_zone": self._short(policy.destination_zones, empty="any zone") if policy else "the destination zone",
            "sources": self._short(policy.sources) if policy else "the sources",
            "destinations": self._short(policy.destinations) if policy else "the destinations",
            "services": self._short(policy.services) if policy else "the services",
            "exposure": exposure,
            "interface": finding.interface_name or "the interface",
            "zone": finding.zone or "the zone",
            "vendor_name": _VENDOR_NAMES.get(self.vendor, "the device"),
            "device": (self.context.device_name if self.context else None) or finding.device_name or "the device",
            "matched": self._matched(),
            **self._pair(),
        }

    def _pair(self) -> dict[str, str]:
        relation = self.finding.rule_relation
        if not relation:
            return {"earlier_ref": "the earlier rule", "later_ref": "the later rule", "later_schedule": "its schedule"}

        def ref(side) -> str:
            number = rule_ref(side.position, side.sequence, inner=True)
            return f"“{side.name}”" + (f" ({number})" if number else "")

        schedule = next((row.later.rsplit(" / ", 1)[-1] for row in relation.fields if row.field == "App / user / schedule"), "its schedule")
        return {"earlier_ref": ref(relation.earlier), "later_ref": ref(relation.later), "later_schedule": schedule}

    def _matched(self) -> str:
        """The service the finding is about -- not every service on the rule."""
        detail = self.finding.evidence[0].detail if self.finding.evidence else ""
        match = re.match(r"\s*[^:]{2,40} service:\s*([^;]+);", detail) or re.search(
            r"clear-text services?:\s*(.+?)(?:[.;](?:\s|$))", detail
        )
        if match:
            return match.group(1).strip()
        if not self.policy:
            return "the service"
        keywords = _CLEAR_TEXT if _control_of(self.finding) == "FRR-POLICY-009" else ()
        named = [
            display_value(v) for v in self.policy.services
            if any(re.search(rf"\b{k}\b", str(v).lower()) for k in keywords)
        ]
        return ", ".join(named[:3]) if named else self._short(self.policy.services)

    def where(self, topic: str) -> str:
        template = _WHERE.get(self.vendor, {}).get(topic) or _GENERIC_WHERE[topic]
        return _fill(template, self.values())


#: Protocols that carry credentials or data unencrypted.
_CLEAR_TEXT = ("http", "telnet", "ftp", "tftp", "ldap", "pop3", "imap", "smtp", "snmp", "syslog", "rsh",
               "rlogin", "rexec", "vnc", "rfb", "x11", "finger", "rsync", "web-browsing")


def _fill(template: str, values: dict[str, str]) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), template)


# ----- playbooks ---------------------------------------------------------------------


@dataclass(frozen=True)
class Playbook:
    action: str
    risk: str
    steps: tuple[str, ...]
    where: str  # a topic of _WHERE
    verify: str
    caution: str


def _narrowing_steps(narrow: str) -> tuple[str, ...]:
    """The safe order for tightening a rule that production traffic uses."""
    return (
        "Find the owner of rule {rule_ref} and why it exists — the change ticket, the rule comment or the application team.",
        "See what the rule really carries: {logs_where}. Look back at least 30 days so monthly and quarter-end jobs show up.",
        narrow,
        "Add the narrower rule(s) directly above {rule_ref}, then disable {rule_ref} — do not delete it yet.",
        "Watch the traffic log for denied connections that {rule_ref} used to allow for 7–14 days, and add a rule for any that are legitimate.",
        "When nothing legitimate is being denied, delete {rule_ref} and record the change and its approval.",
    )


_PLAYBOOKS: dict[str, Playbook] = {
    "FRR-POLICY-001": Playbook(
        action="Replace rule {rule_ref} with rules for the specific flows it serves, then remove it.",
        risk="Any host in {src_zone} can connect to any address in {dst_zone} on any port{exposure}. One compromised host there has an open path for remote control or data theft, and nothing later in the rulebase can stop it, because this rule matches first.",
        steps=_narrowing_steps("From the log, list the real source hosts, destination hosts and ports, and group them into flows — for example “DMZ web servers → vendor update servers on HTTPS”."),
        where="rules",
        verify="After disabling the rule, the traffic log shows no business traffic denied that the new rules should allow; then " + _RESCAN,
        caution="Disabling an any/any rule in one step usually breaks something nobody documented. Keep it disabled, not deleted, until the monitoring period ends so it can be re-enabled in seconds.",
    ),
    "FRR-POLICY-006": Playbook(
        action="Restrict the source of rule {rule_ref} to the hosts or networks that need it.",
        risk="Any host that can reach {src_zone}{exposure} can reach {destinations} on {services}. The destination is exposed to far more systems — and attackers — than the business need requires.",
        steps=_narrowing_steps("From the log, list the source addresses that actually use {services} to {destinations}, and put them in an address group named for their role."),
        where="rules",
        verify="Traffic from the intended sources still works; a test from another host in {src_zone} is denied. Then " + _RESCAN,
        caution="Sources that connect rarely (backups, DR sites, auditors’ scanners) are easy to miss in a short log window.",
    ),
    "FRR-POLICY-007": Playbook(
        action="Restrict the destination of rule {rule_ref} to the servers that need to be reached.",
        risk="{sources} can reach every address in {dst_zone} on {services}{exposure}, not only the servers the rule was meant for, so a compromised source can move sideways across the zone.",
        steps=_narrowing_steps("From the log, list the destination addresses actually reached from {sources}, and put them in an address group."),
        where="rules",
        verify="The intended servers are still reachable; another host in {dst_zone} is not. Then " + _RESCAN,
        caution="Cloud or SaaS destinations change address; use FQDN objects (or the vendor’s internet-service objects) rather than IPs where supported.",
    ),
    "FRR-POLICY-008": Playbook(
        action="Replace service “any” on rule {rule_ref} with the ports the application uses.",
        risk="{sources} can reach {destinations} on every port{exposure} — including remote-administration, file-sharing and database ports the application never needed. Any vulnerable service on those hosts is reachable.",
        steps=_narrowing_steps("From the log, list the destination ports actually used, confirm them with the application owner, and create service objects for them."),
        where="rules",
        verify="The application works with only the listed ports; a connection to another port (for example 3389 or 445) is denied. Then " + _RESCAN,
        caution="Some applications negotiate dynamic ports (FTP active mode, RPC, VoIP). Use the vendor’s application or helper support rather than opening port ranges.",
    ),
    "FRR-POLICY-017": Playbook(
        action="Narrow the source of rule {rule_ref} from a whole subnet to the hosts that need it.",
        risk="Every host in the source subnet ({sources}) can use this access, not only the few that need it, so one compromised workstation inherits it.",
        steps=_narrowing_steps("From the log, list which hosts in {sources} actually use the rule and create a host group for them."),
        where="rules",
        verify="Only the listed hosts can use the rule. Then " + _RESCAN,
        caution="DHCP ranges change host addresses; use reservations or identity-based rules where available.",
    ),
    "FRR-POLICY-018": Playbook(
        action="Narrow the destination of rule {rule_ref} from a whole subnet to the servers that need to be reached.",
        risk="Every host in the destination subnet ({destinations}) is reachable on {services}, including systems that were never meant to be exposed.",
        steps=_narrowing_steps("From the log, list which hosts in {destinations} are really reached and create a host group for them."),
        where="rules",
        verify="Only the listed servers are reachable. Then " + _RESCAN,
        caution="Load-balanced or clustered services can use addresses that appear only at failover; include every node.",
    ),
    "FRR-POLICY-023": Playbook(
        action="Replace the wide port range on rule {rule_ref} with the ports actually used.",
        risk="The range on {rule_ref} opens hundreds or thousands of ports between {src_zone} and {dst_zone}{exposure}, so services nobody intended to expose are reachable.",
        steps=_narrowing_steps("From the log, list the ports actually used within the range and create service objects for just those."),
        where="rules",
        verify="The application works with the narrowed ports. Then " + _RESCAN,
        caution="Applications with genuinely dynamic ports need an application-aware rule or helper, not a hand-picked list that will break.",
    ),
    "FRR-POLICY-009": Playbook(
        action="Move the traffic on rule {rule_ref} from {matched} to its encrypted equivalent, then remove the clear-text service.",
        risk="Passwords and data sent over {matched} through {rule_ref} are unencrypted{exposure}. Anyone on the path between {src_zone} and {dst_zone} can read or change them — and stolen credentials are the usual first step of a breach.",
        steps=(
            "Ask the owner of {destinations} whether the server supports the encrypted protocol (HTTPS for HTTP, SSH/SFTP for Telnet/FTP, LDAPS for LDAP, SNMPv3 for SNMP).",
            "Enable the encrypted service on the server and test it from one client.",
            "Add the encrypted service to rule {rule_ref} (at {rules_where}) and move the clients over.",
            "Remove {matched} from the rule, then switch off the clear-text service on the server so nothing can fall back to it.",
        ),
        where="rules",
        verify="Clients connect over the encrypted protocol; a {matched} connection is refused by the firewall. Then " + _RESCAN,
        caution="Older devices (printers, PLCs, legacy apps) may not support encryption. If so, restrict the rule to those exact hosts and record a time-limited risk acceptance.",
    ),
    "FRR-POLICY-010": Playbook(
        action="Stop exposing RDP on rule {rule_ref}: allow it only from a jump host or through the VPN.",
        risk="RDP is one of the most common ways ransomware gets in. Through {rule_ref}, {sources} can open RDP to {destinations}{exposure}, so stolen or guessed passwords — or an unpatched RDP flaw — give an attacker a desktop on the server.",
        steps=(
            "Confirm who needs RDP to {destinations} and from where (admins, support vendor).",
            "Provide one controlled entry point: a jump host / bastion with MFA, or the VPN with MFA.",
            "Change the source of rule {rule_ref} to that jump host or VPN address pool only (at {rules_where}).",
            "On the servers, require Network Level Authentication and limit RDP to an administrators group.",
            "Remove any other rules that still allow RDP to these servers.",
        ),
        where="rules",
        verify="RDP works from the jump host / VPN and is refused from anywhere else. Then " + _RESCAN,
        caution="Support vendors who connect directly will lose access — agree the new route with them before the change window.",
    ),
    "FRR-POLICY-011": Playbook(
        action="Allow the database service on rule {rule_ref} only from the application servers that use it.",
        risk="Through {rule_ref}, {sources} can connect straight to the database on {matched}{exposure}. A database should be reachable only from its application servers; direct access means stolen credentials or a database flaw expose the data itself.",
        steps=(
            "With the application owner, list the servers that legitimately connect to {destinations} (application and reporting servers, DBAs via jump host).",
            "Change the source of rule {rule_ref} to exactly those hosts (at {rules_where}).",
            "Give database administrators access through a jump host rather than from their workstations.",
            "Check the database’s own listener settings and accounts: no default accounts, encrypted connections where supported.",
        ),
        where="rules",
        verify="The application still works; a connection to the database port from another host is denied. Then " + _RESCAN,
        caution="Reporting tools, ETL jobs and backups often connect on the database port too — include them or they fail overnight.",
    ),
    "FRR-VLAN-002": Playbook(
        action="Limit rule {rule_ref} between the two VLANs to the flows they need.",
        risk="{src_zone} and {dst_zone} are separate VLANs so they can be kept apart; {rule_ref} allows broad traffic between them, so a compromise in one reaches the other.",
        steps=_narrowing_steps("From the log, list the real flows between the two VLANs and create a rule per flow."),
        where="rules",
        verify="The listed flows work; other traffic between the VLANs is denied. Then " + _RESCAN,
        caution="Shared services (DNS, DHCP relay, printing, AD) are often forgotten between VLANs.",
    ),
    "FRR-LOG-001": Playbook(
        action="Turn on traffic logging for rule {rule_ref}.",
        risk="Connections allowed by {rule_ref} leave no record. After an incident nobody can say who connected, when, or how much data moved — and a regulator or auditor will ask.",
        steps=(
            "Enable logging on rule {rule_ref}: {rule_logging_where}.",
            "Make sure logs leave the device for a central log server or SIEM ({syslog_where}) — local logs roll over quickly.",
            "Check log storage can take the extra volume, especially for busy internet rules.",
        ),
        where="rule_logging",
        verify="New connections through {rule_ref} appear in the traffic log and on the log server. Then " + _RESCAN,
        caution="Logging every session on a very busy rule can fill local storage; log at session end and send logs off the box.",
    ),
    "FRR-POLICY-005": Playbook(
        action="Turn on logging for the deny rule(s).",
        risk="Blocked connections leave no record, so scanning, brute-force attempts and misrouted traffic go unnoticed.",
        steps=(
            "Enable logging on each deny rule named in the evidence ({rules_where}).",
            "Send the logs to the central log server or SIEM ({syslog_where}) and alert on spikes.",
        ),
        where="rules",
        verify="Denied connections appear in the log. Then " + _RESCAN,
        caution="Internet-facing deny rules can be noisy; summarise or rate-limit rather than turning logging off.",
    ),
    "FRR-POLICY-014": Playbook(
        action="Add an explicit, logged deny-all rule at the bottom of the rulebase.",
        risk="Traffic that no rule allows is dropped silently by the implicit default. Without a logged deny-all, attempts to reach blocked services are invisible.",
        steps=(
            "Create a rule “Deny all – log”: any source, any destination, any service, action deny, logging on ({rules_where}).",
            "Place it last, below every allow rule.",
            "Watch its log for a few days: legitimate traffic appearing there shows a missing allow rule.",
        ),
        where="rules",
        verify="The last rule is the logged deny-all and its hits appear in the log. Then " + _RESCAN,
        caution="If the rule is placed anywhere but last it blocks everything below it.",
    ),
    "FRR-POLICY-003": Playbook(
        action="Resolve shadowed rule {later_ref}: delete it, or move it above {earlier_ref}, which takes all its traffic.",
        risk="The rulebase does not do what it appears to: a rule that reviewers and auditors read as active never takes effect, because an earlier rule matches all its traffic first.",
        steps=(
            "Open the Rule comparison tab to see both rules side by side.",
            "Ask the owner of {later_ref} what it was added for.",
            "If it only repeats what {earlier_ref} already allows, delete {later_ref} ({rules_where}).",
            "If its tighter scope was the intention, narrow {earlier_ref} so it no longer covers that traffic.",
            "If {later_ref} is a deny, or needs different logging or inspection, move it above {earlier_ref} instead.",
            "Record the decision in the rule comments.",
        ),
        where="rules",
        verify="The Rule comparison no longer shows the pair. Then " + _RESCAN,
        caution="Moving a rule changes what traffic it catches — check the earlier rule still gets the traffic it should.",
    ),
    # FRR-POLICY-003 by verdict: the generic book's first step ("delete it")
    # is wrong when the later rule is the time-limited one -- deleting it
    # leaves the access permanent, which is the real problem.
    "FRR-POLICY-003:temporary_made_permanent": Playbook(
        action="Make the time limit on {later_ref} work: remove the same access from {earlier_ref}, which gives it at all times.",
        risk="Access that was approved for a limited time ({later_schedule}) is also given permanently by an earlier always-on rule, so it never ends. Temporary accounts, interns and contractors keep their access after the approval ran out.",
        steps=(
            "Confirm with the owner of {later_ref} that its access was meant to be temporary ({later_schedule}).",
            "In {earlier_ref}, remove only the users, addresses or groups that {later_ref} covers ({rules_where}); everyone else in {earlier_ref} keeps their access.",
            "If the schedule has ended, delete {later_ref} as well; if it is still running, leave it, and the access stops when the schedule ends.",
            "If the access is meant to be permanent after all, delete {later_ref} and record that decision in the comment of {earlier_ref}.",
        ),
        where="rules",
        verify="Use Can A reach B? from one of those users to the same destination: during the window {later_ref} should decide it, after the window it should be denied. Then " + _RESCAN,
        caution="Removing a group from {earlier_ref} also removes it for every destination {earlier_ref} covers — check the other destinations are still wanted, or move them to a rule of their own first.",
    ),
    "FRR-POLICY-003:delete_later": Playbook(
        action="Delete {later_ref}: {earlier_ref} is checked first and already does everything it does.",
        risk="The rulebase does not do what it appears to: a rule reviewers and auditors read as active never takes effect, because an earlier rule matches all its traffic first.",
        steps=(
            "Open the Rule comparison to see both rules side by side.",
            "Ask the owner of {later_ref} what it was added for.",
            "If {earlier_ref} is the intended rule, delete {later_ref} ({rules_where}).",
            "If the tighter scope of {later_ref} is what was intended, narrow {earlier_ref} so it no longer covers that traffic instead — moving {later_ref} above it changes nothing, since both rules take the same action.",
            "Record the decision in the rule comments.",
        ),
        where="rules",
        verify="The Rule comparison no longer shows the pair. Then " + _RESCAN,
        caution="Narrowing {earlier_ref} removes that access for everything else it covers — check the traffic it still has to carry.",
    ),
    "FRR-POLICY-003:narrow_earlier": Playbook(
        action="Narrow {earlier_ref}, which is broader than it needs to be and hides the more precise {later_ref}.",
        risk="A broad rule placed early takes traffic a precise rule was written for, so the precise rule — and whatever restriction it expressed — never applies.",
        steps=(
            "Open the Rule comparison to see which field of {earlier_ref} is wider.",
            "Find what {earlier_ref} really carries: {logs_where}.",
            "Narrow {earlier_ref} to that traffic ({rules_where}), or remove it if it is no longer needed; {later_ref} then takes effect.",
            "Delete {later_ref} only if {earlier_ref} is in fact the intended rule.",
        ),
        where="rules",
        verify="The Rule comparison no longer shows the pair and the traffic {later_ref} was written for is decided by it. Then " + _RESCAN,
        caution="Narrowing a rule that production traffic uses can cut access — narrow in steps and watch its log.",
    ),
    "FRR-POLICY-024": Playbook(
        action="Delete {rule_ref}: its schedule has ended, so it no longer allows anything.",
        risk="A rule whose time window is over still reads as live access. Editing its schedule later would bring back access that was meant to be over, without a new approval.",
        steps=(
            "Confirm with the owner of {rule_ref} that the time-limited access is over.",
            "Check that no earlier always-on rule still gives the same access — if one does, that is where the access really comes from (see the rule-order findings).",
            "Delete {rule_ref} ({rules_where}), and the one-time schedule if nothing else uses it.",
            "If the access is still needed, raise a new request with a new end date rather than editing the old schedule.",
        ),
        where="rules",
        verify=_RESCAN,
        caution="Deleting the schedule object fails while another rule still uses it — check its references first.",
    ),
    "FRR-USAGE-001": Playbook(
        action="Retire {rule_ref}: the device has not matched it once in the period its counter covers.",
        risk="An allow rule nobody uses is access nobody watches. It stays open for whoever finds it and widens what an attacker can reach after a compromise.",
        steps=(
            "Check the counter period in the evidence. Counters reset on reboot, failover and manual clear; on an HA pair, collect the counts from both units — the standby may have carried the traffic.",
            "Ask the owner of {rule_ref} — the change ticket or the rule comment — whether the access is still needed. Year-end, audit and DR-test flows can be idle for months.",
            "Disable {rule_ref} ({rules_where}) rather than deleting it, and note the date in its comment.",
            "After 2–4 weeks with no complaint and no denied legitimate traffic ({logs_where}), delete it and the objects only it used.",
        ),
        where="rules",
        verify="Collect a fresh hit-count export with the configuration. Then " + _RESCAN,
        caution="A zero count is only as good as the period behind it — do not remove a rule on a count taken soon after a reboot or counter clear.",
    ),
    "FRR-USAGE-002": Playbook(
        action="Retire {rule_ref} unless its owner confirms it is still needed: it was used once but not for 90 days or more.",
        risk="Access for a finished project or migration stays open after the need has gone, unwatched by anyone who would notice misuse.",
        steps=(
            "Ask the owner of {rule_ref} what it was for and whether that still happens — some flows are seasonal.",
            "If it is not needed, disable {rule_ref} ({rules_where}) and record why in its comment.",
            "After 2–4 weeks with no denied legitimate traffic ({logs_where}), delete it.",
        ),
        where="rules",
        verify="Collect a fresh hit-count export with the configuration. Then " + _RESCAN,
        caution="If the owner wants it kept for a rare job, record that and the expected date of next use in the rule comment, so the next review does not ask again.",
    ),
    "FRR-USAGE-003": Playbook(
        action="Replace {rule_ref} with narrow rules for the few flows it really carries.",
        risk="The rule opens far more than its traffic needs: anything in its unrestricted scope can use it, while a handful of legitimate flows go through it.",
        steps=_narrowing_steps("From the log over the counter period, list each distinct source, destination and port the rule carried — with this little traffic the list is short."),
        where="rules",
        verify="The narrow rules carry the listed flows and {rule_ref} is gone. Then " + _RESCAN,
        caution="If the rule does not log, enable logging on it for a few weeks first — the hit count says how much traffic, not which.",
    ),
    "FRR-POLICY-012": Playbook(
        action="Review overlapping rules {earlier_ref} and {later_ref}: merge, narrow or reorder them.",
        risk="Two rules match some of the same traffic, so which one applies depends on order; small changes to either rule can change access unexpectedly.",
        steps=(
            "Open the Rule comparison tab and note what traffic both rules match.",
            "Decide which rule should own the shared traffic, and narrow the other so they no longer overlap — or merge them if they serve the same purpose ({rules_where}).",
        ),
        where="rules",
        verify="The comparison no longer reports an overlap. Then " + _RESCAN,
        caution="Merging rules with different logging or inspection settings changes what is logged or inspected.",
    ),
    "FRR-POLICY-013": Playbook(
        action="Decide whether {earlier_ref} or {later_ref} should win for the traffic they share, then reorder or narrow the other.",
        risk="An earlier rule allows traffic a later rule denies (or the reverse). Only the earlier rule takes effect, so the intended block — or the intended access — is not what the device does.",
        steps=(
            "Open the Rule comparison tab to see both rules and the traffic they share.",
            "Ask the owner which outcome is intended for that traffic.",
            "If {later_ref}’s outcome is the intended one, move it above {earlier_ref} ({rules_where}); otherwise remove or narrow {later_ref} so the rulebase is not misleading.",
        ),
        where="rules",
        verify="Test the shared traffic and confirm it is allowed or denied as intended. Then " + _RESCAN,
        caution="Reordering changes access immediately — do it in a change window with the owner available.",
    ),
    "FRR-POLICY-002": Playbook(
        action="Delete the duplicate rule, keeping one copy with the right logging and comments.",
        risk="Duplicate rules make the rulebase harder to review and invite mistakes: someone narrows one copy while the other keeps the old access open.",
        steps=(
            "Confirm the rules are identical, including users, schedules, applications and logging.",
            "Keep the copy with the correct comment and logging; delete the other ({rules_where}).",
        ),
        where="rules",
        verify=_RESCAN,
        caution="Rules that look identical may differ in hidden fields such as schedules or user groups — compare them fully first.",
    ),
    "FRR-POLICY-004": Playbook(
        action="Delete disabled rule {rule_ref} if nobody needs it.",
        risk="A disabled rule is access waiting to be switched back on — by mistake, or by someone who does not know why it was turned off.",
        steps=(
            "Check the rule comment or change history for why {rule_ref} was disabled, and ask the owner if it is still needed.",
            "Keep a configuration backup, then delete the rule ({rules_where}).",
        ),
        where="rules",
        verify=_RESCAN,
        caution="Some teams disable rules seasonally (year-end, audits); confirm before deleting.",
    ),
    "FRR-POLICY-019": Playbook(
        action="Delete disabled rule {rule_ref}, or fix it before anyone enables it again.",
        risk="{rule_ref} is disabled, but if someone switches it back on it would create the problem named in the title.",
        steps=(
            "Ask the owner whether {rule_ref} will be needed again.",
            "If not, delete it ({rules_where}). If yes, narrow it now so enabling it later is safe.",
        ),
        where="rules",
        verify=_RESCAN,
        caution="Treat a rule that is only “temporarily” disabled as live access when reviewing it.",
    ),
    "FRR-REACH-001": Playbook(
        action="Check whether rule {rule_ref} is still needed: remove it if obsolete, or fix the missing route.",
        risk="No route exists to the destination of {rule_ref}, so the rule does nothing today — it is probably left over from a retired system, and becomes live access the moment someone adds a route.",
        steps=(
            "Ask the owner whether {destinations} still exists.",
            "If it is retired, delete the rule ({rules_where}).",
            "If it is needed, add the missing route ({routes_where}) and confirm the rule is still as narrow as it should be.",
        ),
        where="rules",
        verify=_RESCAN,
        caution="The destination might be reached through a VPN or dynamic routing the export does not show; confirm on the device before deleting.",
    ),
    "FRR-MGMT-001": Playbook(
        action="Disable Telnet and HTTP administration and use SSH and HTTPS only.",
        risk="Administrator usernames and passwords sent over Telnet or HTTP are unencrypted; anyone on the path can capture them and take full control of the firewall.",
        steps=(
            "Confirm SSH and HTTPS administration work for every administrator.",
            "Disable Telnet and HTTP administration on all interfaces ({admin_access_where}).",
            "Update any scripts or monitoring tools that still use Telnet/HTTP.",
        ),
        where="admin_access",
        verify="Telnet (tcp/23) and HTTP (tcp/80) to the firewall’s management addresses are refused. Then " + _RESCAN,
        caution="Keep a console or out-of-band path available in case SSH/HTTPS access is misconfigured.",
    ),
    "FRR-MGMT-004": Playbook(
        action="Disable clear-text administration (Telnet/HTTP) on interface {interface}.",
        risk="Administrator credentials sent to {interface} are unencrypted and can be captured.",
        steps=(
            "Remove Telnet and HTTP from the administrative access of {interface} ({admin_access_where}).",
            "Keep SSH/HTTPS only where administration is actually needed.",
        ),
        where="admin_access",
        verify="Telnet/HTTP to {interface} are refused. Then " + _RESCAN,
        caution="Make sure another management path works before removing access from the interface you are connected through.",
    ),
    "FRR-MGMT-003": Playbook(
        action="Enable SSH and/or HTTPS administration.",
        risk="Without an encrypted management service, the device can only be managed insecurely or from the console.",
        steps=(
            "Enable SSH and/or HTTPS administration on the management interface ({admin_access_where}).",
            "Restrict it to the management network (see the management-access finding).",
        ),
        where="admin_access",
        verify=_RESCAN,
        caution="Generate or install a proper certificate for HTTPS rather than leaving the default self-signed one.",
    ),
    "FRR-MGMT-005": Playbook(
        action="Allow administration only from the management network or jump host.",
        risk="Anyone who can reach the device’s management addresses can try to log in, so a single guessed or stolen password gives control of the firewall.",
        steps=(
            "Agree the management sources: a management subnet, a jump host, the VPN pool for admins.",
            "Restrict administrative access to those sources ({admin_access_where}).",
            "Remove administrative services from interfaces that do not need them.",
        ),
        where="admin_access",
        verify="Login is refused from a normal user network and works from the management network. Then " + _RESCAN,
        caution="Test from the new source before removing the old one, or you can lock yourself out.",
    ),
    "FRR-MGMT-007": Playbook(
        action="Remove administrative services from untrusted zone {zone}; administer through the VPN instead.",
        risk="The firewall’s administration interface is reachable from {zone}. Internet-exposed management pages are scanned constantly and are a frequent target of firewall vulnerabilities.",
        steps=(
            "Confirm administrators can reach management through the VPN or an internal network.",
            "Remove HTTPS/SSH/ping administration from {zone} ({admin_access_where}).",
        ),
        where="admin_access",
        verify="From the internet, the management ports are closed. Then " + _RESCAN,
        caution="If a remote vendor manages the device, give them VPN access before closing this.",
    ),
    "FRR-VLAN-003": Playbook(
        action="Remove administrative services from interface {interface}.",
        risk="Users on this VLAN can reach the firewall’s administration interface; the device should be managed only from the management network.",
        steps=("Remove administrative access (HTTPS, SSH, ping, SNMP) from {interface} ({admin_access_where}).",),
        where="admin_access",
        verify=_RESCAN,
        caution="Check nobody manages the device through this interface before removing access.",
    ),
    "FRR-MGMT-002": Playbook(
        action="Replace SNMPv1/v2c with SNMPv3 (authentication and encryption).",
        risk="SNMPv1/v2c sends its community string — effectively a password — in clear text; with it an attacker can read the device configuration and, with write access, change it.",
        steps=(
            "Create an SNMPv3 user with authentication (SHA) and privacy (AES) ({snmp_where}).",
            "Update the monitoring system to use the SNMPv3 user.",
            "Remove the v1/v2c communities and restrict SNMP to the monitoring servers.",
        ),
        where="snmp",
        verify="Monitoring still collects data; an SNMPv2c query with the old community fails. Then " + _RESCAN,
        caution="Coordinate with the monitoring team — graphs and alerts stop if the poller is not updated at the same time.",
    ),
    "FRR-SNMP-001": Playbook(
        action="Allow SNMPv3 only.",
        risk="SNMPv1/v2c community strings travel in clear text and can be reused to read — or change — the configuration.",
        steps=(
            "Move monitoring to SNMPv3 with authentication and privacy ({snmp_where}).",
            "Delete the v1/v2c communities.",
        ),
        where="snmp",
        verify="Only SNMPv3 queries succeed. Then " + _RESCAN,
        caution="Update the monitoring system first.",
    ),
    "FRR-AUTH-001": Playbook(
        action="Configure a password policy for local administrator accounts.",
        risk="Without a policy, administrators can set short or simple passwords that are quickly guessed.",
        steps=(
            "Set minimum length 12, all character classes, history and maximum age per the client’s standard ({password_where}).",
            "Ask administrators to change their passwords so the policy applies.",
        ),
        where="password",
        verify=_RESCAN,
        caution="Existing passwords are usually not re-checked until changed.",
    ),
    "FRR-AUTH-002": Playbook(
        action="Set a maximum password age (for example 90 days) for local accounts.",
        risk="Passwords that never expire stay valid for years after they have been shared or leaked.",
        steps=("Set password expiry in {password_where}.", "Or better, move administrators to central authentication with MFA (see the AAA finding)."),
        where="password",
        verify=_RESCAN,
        caution="Service accounts used by scripts will break when their password expires — plan their rotation.",
    ),
    "FRR-AUTH-004": Playbook(
        action="Enable a warning before passwords expire.",
        risk="Without warning, administrators are locked out when a password expires, which leads to shared emergency passwords.",
        steps=("Enable the expiry warning in {password_where}.",),
        where="password",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-AUTH-007": Playbook(
        action="Raise the minimum password length to at least 12 characters.",
        risk="Short passwords can be guessed or cracked quickly; PCI DSS 4.0 requires 12 characters.",
        steps=("Set the minimum length to 12 or more in {password_where}.", "Have administrators change their passwords."),
        where="password",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-AUTH-008": Playbook(
        action="Require upper case, lower case, numbers and special characters in passwords.",
        risk="Passwords made of one character type are far easier to guess.",
        steps=("Enable all character-class requirements in {password_where}.",),
        where="password",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-AUTH-009": Playbook(
        action="Prevent reuse of recent passwords.",
        risk="Without history, a forced change can simply be undone by setting the old password again.",
        steps=("Set password history (for example the last 4–5) in {password_where}.",),
        where="password",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-AUTH-010": Playbook(
        action="Lock accounts after repeated failed logins.",
        risk="Without lockout, an attacker who can reach the login page can try passwords indefinitely.",
        steps=("Lock the account (or the source) for 10–30 minutes after 5 failed attempts ({lockout_where}).",),
        where="lockout",
        verify="Five wrong passwords lock the test account. Then " + _RESCAN,
        caution="Lockout by account can be abused to lock real admins out; lockout by source address or a short duration is safer.",
    ),
    "FRR-AAA-001": Playbook(
        action="Authenticate administrators against a central server (RADIUS/TACACS+/LDAP) with MFA.",
        risk="With local accounts only, leavers keep their access until someone remembers to delete them, there is no MFA, and there is no central record of who logged in.",
        steps=(
            "Configure the organisation’s RADIUS/TACACS+ or LDAP server ({aaa_where}).",
            "Map administrator groups to firewall roles, with MFA on the authentication server.",
            "Keep one local break-glass account with a vaulted password; remove other local accounts.",
        ),
        where="aaa",
        verify="An administrator logs in with directory credentials and MFA. Then " + _RESCAN,
        caution="Test the fallback to the break-glass account before relying on the central server.",
    ),
    "FRR-ADMIN-001": Playbook(
        action="Set an administrator idle timeout of 10–15 minutes.",
        risk="An administrator session left open on an unattended workstation can be used by anyone who sits down at it.",
        steps=("Set the idle timeout in {admin_settings_where}.",),
        where="admin_settings",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-ADMIN-003": Playbook(
        action="Shorten the administrator idle timeout to 10–15 minutes.",
        risk="A long timeout leaves unattended administrator sessions usable for hours.",
        steps=("Lower the idle timeout in {admin_settings_where}.",),
        where="admin_settings",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-ADMIN-004": Playbook(
        action="Enable automatic logout of idle administrator sessions.",
        risk="Administrator sessions never end on their own, so an unattended console stays logged in.",
        steps=("Enable session logout in {admin_settings_where}.",),
        where="admin_settings",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-BANNER-001": Playbook(
        action="Configure a pre-login warning banner.",
        risk="Without a banner stating that access is restricted and monitored, prosecuting unauthorised access can be harder in some jurisdictions.",
        steps=("Add the organisation’s approved legal notice as the login banner ({banner_where}).",),
        where="banner",
        verify=_RESCAN,
        caution="Use the wording approved by the client’s legal team; do not reveal the device model or version in it.",
    ),
    "FRR-BANNER-002": Playbook(
        action="Configure a post-login banner.",
        risk="Administrators are not reminded of the acceptable-use terms after logging in.",
        steps=("Add the post-login message ({banner_where}).",),
        where="banner",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-NTP-001": Playbook(
        action="Configure at least two NTP servers.",
        risk="Without reliable time, log timestamps cannot be matched across systems during an investigation, and certificate checks can fail.",
        steps=("Add two or more internal (or trusted public) NTP servers ({ntp_where}).",),
        where="ntp",
        verify="The device shows time synchronised. Then " + _RESCAN,
        caution="",
    ),
    "FRR-NTP-002": Playbook(
        action="Enable NTP authentication.",
        risk="Unauthenticated time can be spoofed to confuse logs or break certificate validation.",
        steps=("Configure NTP keys shared with the time servers ({ntp_where}).",),
        where="ntp",
        verify=_RESCAN,
        caution="The NTP servers must support the same key type.",
    ),
    "FRR-LOG-002": Playbook(
        action="Send logs to a central syslog server or SIEM.",
        risk="Logs kept only on the firewall are lost when it fills up, fails or is tampered with by an attacker.",
        steps=("Add the central syslog/SIEM server ({syslog_where}) and select traffic, event and system logs.",),
        where="syslog",
        verify="Events from the firewall arrive at the log server. Then " + _RESCAN,
        caution="Use TLS syslog where supported; plain syslog crosses the network unencrypted.",
    ),
    "FRR-RESILIENCE-001": Playbook(
        action="Decide with the client whether this firewall needs a high-availability pair.",
        risk="A single firewall is a single point of failure: a hardware fault or failed upgrade takes down everything behind it.",
        steps=(
            "Confirm with the client how critical the services behind this firewall are and what downtime is acceptable.",
            "If HA is needed, budget a second identical unit and configure it ({ha_where}).",
            "If not, record the risk acceptance and keep a tested configuration backup and spare-hardware plan.",
        ),
        where="ha",
        verify=_RESCAN,
        caution="This is a business decision with cost, not only a configuration change.",
    ),
    "FRR-VPN-002": Playbook(
        action="Move the VPN to strong algorithms: AES-256 (GCM), SHA-256 or better, DH group 14+ (19/20 preferred).",
        risk="Weak VPN algorithms (DES/3DES, MD5, SHA-1, small DH groups) can be broken or forged, exposing traffic between sites.",
        steps=(
            "Agree the new proposal with the administrator of the peer device.",
            "Update the phase 1 and phase 2 proposals on both ends in the same change window ({vpn_where}).",
        ),
        where="vpn",
        verify="The tunnel re-establishes with the new algorithms. Then " + _RESCAN,
        caution="If only one side is changed, the tunnel goes down — coordinate with the peer.",
    ),
    "FRR-INTF-001": Playbook(
        action="Assign interface {interface} to a zone, or disable it if unused.",
        risk="An interface outside any zone is not covered by zone-based rules the way the rest of the network is, so traffic through it may not be filtered as intended.",
        steps=("If the interface is used, add it to the correct zone ({interfaces_where}); if not, disable it.",),
        where="interfaces",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-INTF-002": Playbook(
        action="Disable interface {interface} if it is not used.",
        risk="An enabled, unused interface is a port someone can plug into.",
        steps=("Confirm nothing is connected to {interface}, then disable it ({interfaces_where}).",),
        where="interfaces",
        verify=_RESCAN,
        caution="HA heartbeat or management links may have no IP address but still be in use.",
    ),
    "FRR-INTF-003": Playbook(
        action="Disable the unused interfaces.",
        risk="Enabled, unused ports can be used to connect unauthorised devices.",
        steps=("Disable each unused interface listed in the evidence ({interfaces_where}).",),
        where="interfaces",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-VLAN-001": Playbook(
        action="Bind VLAN interface {interface} to a zone and filter its traffic.",
        risk="Traffic on this VLAN is not governed by the zone rules, so it may pass without the filtering applied elsewhere.",
        steps=("Add {interface} to the right zone ({interfaces_where}) and create the rules its traffic needs.",),
        where="interfaces",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-SERVICE-001": Playbook(
        action="Narrow the custom service object to the ports actually needed.",
        risk="A service object with a wide port range opens that whole range on every rule that uses it.",
        steps=(
            "Find the rules that use the object (the evidence names it).",
            "Replace the range with the specific ports the application uses ({services_where}).",
        ),
        where="services",
        verify=_RESCAN,
        caution="Changing a shared object changes every rule that uses it at once.",
    ),
    "FRR-OBJECT-001": Playbook(
        action="Delete address objects no rule uses.",
        risk="Unused objects clutter the configuration and make review slower and error-prone.",
        steps=("After a configuration backup, delete the unused objects ({objects_where}).",),
        where="objects",
        verify=_RESCAN,
        caution="Objects can be referenced by NAT, VPN or routing — check before deleting.",
    ),
    "FRR-OBJECT-002": Playbook(
        action="Define the missing address objects, or fix the rules that reference them.",
        risk="A rule that references an undefined object may not match what its author intended.",
        steps=("Create the missing objects or correct the rule references ({objects_where}).",),
        where="objects",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-NAT-001": Playbook(
        action="Check each NAT rule has a matching firewall rule, or remove it.",
        risk="A NAT rule with no matching firewall rule is either dead configuration or depends on access that is not documented.",
        steps=("For each NAT rule in the evidence, find its firewall rule; remove the NAT rule if obsolete ({nat_where}).",),
        where="nat",
        verify=_RESCAN,
        caution="Published servers depend on these rules — confirm with the owner first.",
    ),
    "FRR-ROUTE-001": Playbook(
        action="Confirm the default route is the intended internet or WAN path, and that egress rules limit what may leave.",
        risk="Traffic with no specific route leaves the network by the default route; without egress filtering, compromised hosts can reach anywhere.",
        steps=("Confirm the next hop with the network team ({routes_where}).", "Make sure outbound rules restrict what internal zones may reach."),
        where="routes",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-ROUTE-002": Playbook(
        action="Confirm the interface of the static route on the device.",
        risk="The export does not show which interface the route uses, so the path traffic takes cannot be verified from the configuration.",
        steps=("Check the route on the device ({routes_where}) and record the interface.",),
        where="routes",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-ROUTE-003": Playbook(
        action="Set a limit on the OSPF link-state database.",
        risk="Without a limit, a misconfigured or malicious neighbour can flood routes and exhaust the firewall’s memory.",
        steps=("Configure the OSPF database-overflow / maximum-LSA limit ({routes_where}).",),
        where="routes",
        verify=_RESCAN,
        caution="Size the limit above the normal route count or legitimate routes are dropped.",
    ),
    "FRR-FILTER-001": Playbook(
        action="Define firewall rules for the traffic this device should filter.",
        risk="No filtering rules were found, so the device may be passing traffic without restriction.",
        steps=("Confirm with the owner what this device is meant to filter, then build the rulebase ({rules_where}).",),
        where="rules",
        verify=_RESCAN,
        caution="If the export was taken from the wrong context or is incomplete, re-export before acting.",
    ),
    "FRR-SPOOF-001": Playbook(
        action="Turn on reverse-path (anti-spoofing) checking on the internet-facing interface.",
        risk="Packets with forged source addresses are accepted on the internet side and matched against rules written for trusted hosts.",
        steps=(
            "Confirm the interface has no asymmetric return path (traffic leaving one ISP link and returning on another).",
            "Enable source verification on the interface ({interfaces_where}).",
        ),
        where="interfaces",
        verify="Traffic through the interface still flows; the drop counter for reverse-path failures starts counting. Then " + _RESCAN,
        caution="Strict reverse-path checking drops legitimate traffic on asymmetric links; use loose mode there.",
    ),
    "FRR-SPOOF-002": Playbook(
        action="Stop accepting private and reserved source addresses from the internet.",
        risk="Traffic claiming a private address on the internet side is forged or misrouted, and this rule trusts it.",
        steps=(
            "Check whether the rule was meant for another interface (VPN tunnel, MPLS link) and move it there ({rules_where}).",
            "Otherwise remove the private and reserved ranges from the rule's source, and add a deny for RFC 1918 and bogon sources at the top of the internet interface's rules.",
        ),
        where="rules",
        verify=_RESCAN,
        caution="Confirm with the network team that no provider link legitimately uses private addressing.",
    ),
    "FRR-POLICY-025": Playbook(
        action="Attach intrusion prevention to the rules that carry internet traffic.",
        risk="Exploits against the services behind these rules are passed through unchanged.",
        steps=(
            "Create or pick an IPS / vulnerability-protection profile that blocks critical and high signatures.",
            "Apply it to the rules listed in the evidence, inbound rules to published services first ({inspection_where}).",
        ),
        where="inspection",
        verify="The rules show the profile attached and IPS events appear in the threat log. Then " + _RESCAN,
        caution="IPS needs a valid licence and adds load; run in monitor mode for a week before blocking if the service is sensitive.",
    ),
    "FRR-SNMP-004": Playbook(
        action="Replace the default SNMP community.",
        risk="Default community strings are the first values scanners try; with one, anyone who can reach SNMP reads the device's configuration.",
        steps=(
            "Configure SNMPv3 with authentication and privacy for the monitoring system ({snmp_where}).",
            "Delete the default community once monitoring works over the new credentials.",
        ),
        where="snmp",
        verify="A query with the old community fails. Then " + _RESCAN,
        caution="Update the monitoring system first, or monitoring stops.",
    ),
    "FRR-MGMT-009": Playbook(
        action="Allow only SSH version 2 and TLS 1.2 or later for administration.",
        risk="Administrator credentials and changes sent over SSH v1, TLS 1.0/1.1 or weak ciphers can be recovered or altered in transit.",
        steps=(
            "Check that the management tools and jump hosts support TLS 1.2 and SSH v2.",
            "Change the administration protocol settings ({admin_settings_where}).",
        ),
        where="admin_settings",
        verify="An administration login still works; a TLS 1.0 connection is refused. Then " + _RESCAN,
        caution="Old management clients may stop connecting; test from each before applying.",
    ),
    # Tier 2 (2026-10-01): vendor hardening.
    "FRR-VPN-004": Playbook(
        action="Raise the SSL-VPN minimum protocol to TLS 1.2.",
        risk="Remote-access sessions negotiated with TLS 1.0/1.1 can be downgraded or decrypted, exposing VPN logins on untrusted networks.",
        steps=(
            "Check that the FortiClient versions in use support TLS 1.2 (all supported releases do).",
            "Set the minimum version under the SSL-VPN settings ({vpn_where}).",
        ),
        where="vpn",
        verify="A FortiClient connection still succeeds; a TLS 1.0 client is refused. Then " + _RESCAN,
        caution="Very old clients or embedded devices using SSL-VPN web mode may stop connecting.",
    ),
    "FRR-RESILIENCE-002": Playbook(
        action="Monitor the data interfaces whose loss should make the cluster fail over.",
        risk="A failed link on the primary does not trigger failover, so traffic through it stops while the cluster reports healthy.",
        steps=(
            "List the interfaces carrying production traffic (internet, core, DMZ).",
            "Add them to the HA monitor list ({ha_where}).",
        ),
        where="ha",
        verify="In a maintenance window, unplug a monitored link on the primary: the secondary takes over. Then " + _RESCAN,
        caution="Do not monitor interfaces that flap or are expected to be down; each failure causes a failover.",
    ),
    "FRR-LOG-005": Playbook(
        action="Send logs over an encrypted, reliable channel.",
        risk="Logs in clear text can be read or altered on the way to the log server, weakening the audit trail.",
        steps=(
            "Confirm the log server accepts syslog over TLS (RFC 5425), or use FortiAnalyzer.",
            "Switch the log destination to reliable mode with high encryption ({syslog_where}).",
        ),
        where="syslog",
        verify="New events arrive at the log server over TCP/6514. Then " + _RESCAN,
        caution="A server without TLS support stops receiving logs; change both ends together.",
    ),
    "FRR-SERVICE-004": Playbook(
        action="Turn off USB auto-install of configuration and firmware.",
        risk="Anyone with brief physical access can load their own configuration or firmware from a USB key at boot.",
        steps=("Disable both auto-install options ({firmware_where}).",),
        where="firmware",
        verify=_RESCAN,
        caution="Field-replacement procedures that rely on USB staging need another method (FortiManager, TFTP).",
    ),
    "FRR-AUTH-011": Playbook(
        action="Disable password recovery.",
        risk="Anyone at the console during boot can reset the administrator passwords and take over the firewall.",
        steps=(
            "Confirm a documented recovery path exists (reimage from backup or RMA).",
            "Add 'no service password-recovery' ({admin_settings_where}).",
        ),
        where="admin_settings",
        verify=_RESCAN,
        caution="With recovery off, a lost password means reimaging; keep the enable and admin credentials in the password vault.",
    ),
    "FRR-AUTH-012": Playbook(
        action="Encrypt stored secrets with AES under a master passphrase.",
        risk="Pre-shared keys and AAA keys in a configuration backup can be recovered and used to impersonate VPN peers or the AAA server.",
        steps=(
            "Store a new master passphrase in the password vault.",
            "Set it and enable AES password encryption ({admin_settings_where}).",
            "Save the configuration so the secrets are rewritten encrypted.",
        ),
        where="admin_settings",
        verify="'show running-config' shows secrets as encrypted (type 8 style). Then " + _RESCAN,
        caution="The passphrase is needed to restore the configuration on another unit; losing it loses every stored secret.",
    ),
    "FRR-SERVICE-005": Playbook(
        action="Turn DNS guard back on.",
        risk="Without DNS guard, spoofed and repeated DNS answers pass, helping cache poisoning and amplification.",
        steps=("Remove 'no dns-guard' ({admin_settings_where}).",),
        where="admin_settings",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-INTF-004": Playbook(
        action="Turn off proxy ARP on the internet-facing interface.",
        risk="The firewall answers ARP for addresses behind it on the outside segment, disclosing addressing and attracting traffic.",
        steps=(
            "Check that no NAT on that interface depends on proxy ARP (static NAT to an unassigned outside address does).",
            "Add 'sysopt noproxyarp <interface>' ({interfaces_where}).",
        ),
        where="interfaces",
        verify=_RESCAN,
        caution="Static NAT that relies on proxy ARP stops answering; move those addresses to an interface subnet or add 'route-lookup'.",
    ),
    "FRR-MGMT-010": Playbook(
        action="Restrict ICMP to the firewall on the internet-facing interface.",
        risk="The firewall answers echo, timestamp and mask requests from the internet, helping attackers map the network.",
        steps=(
            "Permit only echo-reply, unreachable and time-exceeded (and echo from monitoring hosts if needed).",
            "End the list with 'icmp deny any <interface>' ({admin_access_where}).",
        ),
        where="admin_access",
        verify="An external ping to the interface times out; path-MTU discovery still works. Then " + _RESCAN,
        caution="Blocking unreachable messages breaks path-MTU discovery; keep 'unreachable' permitted.",
    ),
    "FRR-LOG-006": Playbook(
        action="Stamp every log message with the time and the sending firewall.",
        risk="Events without time or origin cannot be correlated across devices during an investigation.",
        steps=("Enable 'logging timestamp' and 'logging device-id hostname' ({syslog_where}).",),
        where="syslog",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-MGMT-011": Playbook(
        action="Limit the management interface to the administrator and monitoring subnets.",
        risk="The management web UI, SSH and API answer any host that can reach them, exposing the firewall's own login.",
        steps=(
            "List the subnets administrators, Panorama and monitoring use.",
            "Add them as Permitted IP Addresses on the management interface ({admin_access_where}).",
            "Commit.",
        ),
        where="admin_access",
        verify="Management access works from an admin host and is refused from any other. Then " + _RESCAN,
        caution="Leave out an administrator subnet and those administrators are locked out; keep console access ready.",
    ),
    "FRR-SERVICE-006": Playbook(
        action="Schedule automatic content updates.",
        risk="Threat, antivirus and WildFire signatures go stale, so new exploits and malware pass the security profiles.",
        steps=(
            "Confirm the subscriptions are licensed (Device › Licenses).",
            "Schedule Applications and Threats, Antivirus and WildFire to download and install ({firmware_where}).",
        ),
        where="firmware",
        verify="Device › Dynamic Updates shows a schedule and a recent install for each. Then " + _RESCAN,
        caution="Use a threshold (for example 24 hours) for Applications and Threats so new App-IDs do not change rule matching unannounced.",
    ),
    "FRR-POLICY-028": Playbook(
        action="Add web filtering and application control to the rules that reach the internet.",
        risk="What users and compromised hosts reach on the internet is decided by port alone.",
        steps=(
            "Create (or reuse) a web filter and an application control sensor matching the acceptable-use policy.",
            "Attach both to each listed rule ({inspection_where}).",
        ),
        where="inspection",
        verify=_RESCAN,
        caution="Start blocking categories in monitor mode for a week to catch business applications first.",
    ),
    "FRR-POLICY-029": Playbook(
        action="Name the applications each rule exists for instead of 'any'.",
        risk="Any application, including tunnelling and remote-access tools, runs over the ports these rules open.",
        steps=(
            "Use Policy Optimizer to see which applications each rule actually carries.",
            "Replace 'any' with those applications and set service to application-default ({rules_where}).",
        ),
        where="rules",
        verify=_RESCAN,
        caution="Change one rule at a time and watch the traffic log for denies of business applications.",
    ),
    "FRR-POLICY-030": Playbook(
        action="Set service to application-default on rules that name applications.",
        risk="Named applications are allowed on every port, so they can be used to evade port-based controls.",
        steps=("Change the rule's service from 'any' to 'application-default' ({rules_where}).",),
        where="rules",
        verify=_RESCAN,
        caution="An application deliberately run on a non-standard port needs that port listed explicitly.",
    ),
    # Tier 3 (2026-10-01): evidence the export cannot hold. The assessor task
    # (manual_validation.py) carries the device commands and pass criteria.
    "FRR-REVIEW-001": Playbook(
        action="Show that this rule set was reviewed in the last six months.",
        risk="Unreviewed rules accumulate: temporary access becomes permanent and over-broad access goes unnoticed.",
        steps=(
            "Collect the last review record: date, reviewer, approver, rules examined and changes raised.",
            "If it is older than six months, review the rule set now, starting with the findings in this report, and record the outcome.",
        ),
        where="rules",
        verify="Attach the review record to the Action tracker item and mark it verified.",
        caution="",
    ),
    "FRR-FIRMWARE-001": Playbook(
        action="Confirm the running image is the genuine vendor build.",
        risk="A tampered image can hide a backdoor that no configuration review will find.",
        steps=(
            "Run the image verification command from the assessor task and record the hash.",
            "Compare it with the checksum the vendor publishes for that build; investigate any mismatch before anything else.",
        ),
        where="firmware",
        verify="Attach the command output and the vendor checksum to the Action tracker item.",
        caution="A mismatch is an incident, not a configuration change: preserve the device state before reimaging.",
    ),
    "FRR-ADMIN-006": Playbook(
        action="Keep one controlled emergency account and remove routine local logins.",
        risk="Local accounts bypass central authentication and its logging; shared ones survive staff changes.",
        steps=(
            "Name the emergency account and put its password in the vault with access logged.",
            "Alert on every login by that account and rotate its password after each use.",
            "Remove or justify every other local administrator ({admin_settings_where}).",
        ),
        where="admin_settings",
        verify="Attach the procedure and the alert rule; then " + _RESCAN,
        caution="Test the central login path before removing local accounts, or administrators can be locked out.",
    ),
    "FRR-MGMT-012": Playbook(
        action="Confirm the SSH host key is at least 2048-bit RSA, ECDSA or Ed25519.",
        risk="A short host key lets an attacker on the management path impersonate the firewall and capture administrator logins.",
        steps=(
            "Read the host key size with the command in the assessor task.",
            "If it is RSA below 2048 bits, generate a new key (3072-bit RSA or ECDSA) and update administrators' known-hosts entries.",
        ),
        where="admin_settings",
        verify="The key-size output is attached to the Action tracker item.",
        caution="A new host key changes the fingerprint administrators see; announce it so the warning is not mistaken for an attack.",
    ),
    "FRR-SCOPE-002": Playbook(
        action="Prove the cardholder-data segments are isolated with a segmentation test.",
        risk="If segmentation fails, every connected system is in PCI scope and the cardholder data is reachable from it.",
        steps=(
            "Collect the latest segmentation penetration test and check it covers the segments named in the evidence.",
            "If it is older than 12 months (6 for service providers), predates a significant change, or misses these segments, commission a new one.",
        ),
        where="rules",
        verify="Attach the test report and the closure of its findings to the Action tracker item.",
        caution="",
    ),
    "FRR-DOS-001": Playbook(
        action="Put DoS / flood protection on the internet-facing interface or zone.",
        risk="Floods and scans reach the session table unrestricted; one flood can take down every service on the device.",
        steps=(
            "If an upstream DDoS service protects this link, record it as the compensating control and stop here.",
            "Create a DoS policy or zone protection profile with SYN, UDP and ICMP flood and scan thresholds, and apply it to the interface or zone ({interfaces_where}).",
        ),
        where="interfaces",
        verify="The protection shows as applied and its counters increase under a test scan. Then " + _RESCAN,
        caution="Set thresholds above normal peak traffic, or legitimate bursts are dropped; start in alert-only mode.",
    ),
    "FRR-ROUTE-004": Playbook(
        action="Authenticate the routing adjacency.",
        risk="Anyone who can reach the routing segment or spoof the peer can inject routes and redirect traffic.",
        steps=(
            "Agree a key with the owner of the neighbouring router.",
            "Configure OSPF message-digest authentication, or a BGP neighbour password, on both sides in one window ({routes_where}).",
        ),
        where="routes",
        verify="The adjacency comes back up with authentication shown. Then " + _RESCAN,
        caution="The adjacency drops until both sides match; schedule it as a change.",
    ),
    "FRR-POLICY-026": Playbook(
        action="Record why each allow rule exists.",
        risk="Rules with no recorded purpose cannot be reviewed, so they are never removed.",
        steps=(
            "For each rule in the evidence, find the owner and purpose from the change records or the application team.",
            "Write the owner, purpose and change reference into the rule's description ({rules_where}), and make it mandatory in the change process.",
        ),
        where="rules",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-POLICY-027": Playbook(
        action="Match the rule on the destination port, not the source port.",
        risk="The source port is chosen by the sender, so anything sent from that port reaches every destination port.",
        steps=(
            "Confirm with the owner which destination service the rule is for.",
            "Move the port into the destination service field and clear the source-port match ({rules_where}).",
        ),
        where="rules",
        verify=_RESCAN,
        caution="",
    ),
    "FRR-ZONE-001": Playbook(
        action="Deny traffic inside the zone by default and allow only the flows that are needed.",
        risk="Hosts on the zone's member interfaces reach each other on any port with no rule, inspection or log.",
        steps=(
            "From the traffic log, list the flows that really run between the zone's members.",
            "Add allow rules for those flows, then set the zone to deny intra-zone traffic ({interfaces_where}).",
        ),
        where="interfaces",
        verify="The needed flows still work and are logged under the new rules. Then " + _RESCAN,
        caution="Changing intra-zone behaviour cuts any flow that has no rule; add the rules first.",
    ),
    "FRR-AAA-002": Playbook(
        action="Record and authorize administrator commands on the TACACS+ server.",
        risk="Without command accounting there is no record of what administrators changed; without authorization every command is allowed.",
        steps=(
            "Confirm the TACACS+ server has command accounting and a command-authorization policy for the admin groups.",
            "Enable command accounting and command authorization towards the TACACS+ group, with LOCAL as fallback ({aaa_where}).",
        ),
        where="aaa",
        verify="Commands run on the device appear in the TACACS+ accounting log. Then " + _RESCAN,
        caution="Test with a second session open: a wrong authorization policy can lock administrators out.",
    ),
    "FRR-POLICY-020": Playbook(
        action="Apply malware scanning to the rules that allow file transfer.",
        risk="Files crossing these rules are not scanned, so malware can be downloaded or moved between zones unchecked.",
        steps=("Attach an antivirus / file-inspection profile to the rules listed in the evidence ({inspection_where}).",),
        where="inspection",
        verify=_RESCAN,
        caution="Scanning needs a valid licence and adds load; check sizing.",
    ),
    "FRR-POLICY-021": Playbook(
        action="Use full (deep) SSL inspection where policy and law allow.",
        risk="Certificate-only inspection cannot see inside encrypted traffic, so malware and data leaks over HTTPS pass unseen.",
        steps=(
            "Agree with the client which categories may be decrypted (exclude banking, health and similar).",
            "Deploy the inspection CA to clients and switch the profile to full inspection ({inspection_where}).",
        ),
        where="inspection",
        verify=_RESCAN,
        caution="Decryption has legal, privacy and performance implications — get written approval.",
    ),
    "FRR-CERT-001": Playbook(
        action="Check the certificate expiry dates on the device.",
        risk="The export does not show when certificates expire; an expired certificate breaks VPNs and the admin interface without warning.",
        steps=("List certificates and their expiry on the device, and put renewals in the calendar.",),
        where="admin_settings",
        verify="Confirm on the device; this item is closed by the assessor.",
        caution="",
    ),

    # ----- switch / router controls (2026-12-10) -------------------------------
    "FRR-L2-008": Playbook(
        action="Turn on DHCP snooping for every user VLAN.",
        risk="Any host on an access VLAN can answer DHCP and hand out itself as gateway or DNS server, intercepting its neighbours' traffic.",
        steps=(
            "List the access VLANs and the uplink ports that lead to the real DHCP servers or relays.",
            "Mark those uplinks as trusted, then enable DHCP snooping globally and on the access VLANs ({interfaces_where}).",
            "Rate-limit DHCP on untrusted ports so a flood cannot exhaust the switch.",
        ),
        where="interfaces",
        verify="'show ip dhcp snooping' lists the VLANs as enabled and the binding table fills as clients renew. Then " + _RESCAN,
        caution="Enable it in a window: a DHCP server or relay behind a port left untrusted stops serving clients until the port is trusted.",
    ),
    "FRR-L2-009": Playbook(
        action="Turn on Dynamic ARP Inspection for the user VLANs.",
        risk="A host can poison its neighbours' ARP caches and sit in the middle of their traffic, including the default gateway's.",
        steps=(
            "Confirm DHCP snooping is running on the same VLANs; DAI checks ARP against its binding table.",
            "Add ARP ACLs for hosts with static addresses (printers, servers) so they are not dropped.",
            "Trust the uplinks and enable ARP inspection on the access VLANs ({interfaces_where}).",
        ),
        where="interfaces",
        verify="'show ip arp inspection' shows the VLANs active and no unexpected drops. Then " + _RESCAN,
        caution="Hosts with static addresses lose connectivity until an ARP ACL covers them; start with one VLAN.",
    ),
    "FRR-L2-010": Playbook(
        action="Limit broadcast and multicast storms on access ports.",
        risk="One faulty or malicious endpoint can flood the VLAN and take every other host on it offline.",
        steps=("Add a storm-control broadcast (and multicast) threshold to the access-port template ({interfaces_where}).",),
        where="interfaces",
        verify="'show storm-control' lists the thresholds on the access ports. Then " + _RESCAN,
        caution="Set the threshold above normal broadcast levels (1–5 %) and prefer a trap action at first, so a busy port is not shut down.",
    ),
    "FRR-L2-011": Playbook(
        action="Stop VTP from rewriting the VLAN database.",
        risk="A switch connected on any trunk can replace or delete every VLAN in the domain.",
        steps=(
            "Decide whether VTP is needed. If not, set VTP to transparent or off ({interfaces_where}).",
            "If it is, move to VTP version 3 with a password and one primary server.",
        ),
        where="interfaces",
        verify="'show vtp status' shows transparent/off, or version 3 with a primary server. Then " + _RESCAN,
        caution="Changing a server to transparent keeps its VLANs but stops it propagating changes; add new VLANs on each switch afterwards.",
    ),
    "FRR-L2-012": Playbook(
        action="Move the native VLAN of every trunk off VLAN 1.",
        risk="Double-tagged frames from VLAN 1 can reach other VLANs across the trunk (VLAN hopping).",
        steps=(
            "Create an unused VLAN for the native VLAN with no hosts and no routed interface.",
            "Set it as the native VLAN on both ends of each trunk in the same window ({interfaces_where}), or tag the native VLAN globally.",
        ),
        where="interfaces",
        verify="'show interfaces trunk' shows the new native VLAN on both ends and no native-VLAN-mismatch messages. Then " + _RESCAN,
        caution="A mismatch between the two ends merges the two native VLANs; change both sides together.",
    ),
    "FRR-L2-013": Playbook(
        action="Take access ports out of VLAN 1.",
        risk="Hosts on these ports share a VLAN with switch control traffic and with every port nobody configured.",
        steps=(
            "Assign each listed port to the VLAN it serves ({interfaces_where}).",
            "Put ports that serve nothing in an unrouted parking VLAN and shut them down.",
        ),
        where="interfaces",
        verify=_RESCAN,
        caution="The host on the port gets a new address in its new VLAN; agree the move with its owner.",
    ),
    "FRR-L2-014": Playbook(
        action="Prune each trunk to the VLANs it needs.",
        risk="Every VLAN on the switch, including ones added later, crosses the link; a problem on the far side reaches all of them.",
        steps=(
            "From 'show interfaces trunk' on both ends, list the VLANs actually in use on each link.",
            "Set an explicit allowed-VLAN list on both ends ({interfaces_where}).",
        ),
        where="interfaces",
        verify=_RESCAN,
        caution="Use the 'add' form when extending a list later; replacing the list removes VLANs from the trunk.",
    ),
    "FRR-L2-015": Playbook(
        action="Enable IP Source Guard on user access ports.",
        risk="A host can send traffic as another host's address, defeating address-based ACLs and misattributing logs.",
        steps=(
            "Confirm DHCP snooping is running and its binding table is populated.",
            "Enable source verification on the access-port template ({interfaces_where}); add static bindings for hosts with fixed addresses.",
        ),
        where="interfaces",
        verify="'show ip verify source' lists the ports with their permitted addresses. Then " + _RESCAN,
        caution="Hosts with static addresses and no binding are blocked; pilot on one switch first.",
    ),
    "FRR-ROUTE-005": Playbook(
        action="Limit how many prefixes each eBGP neighbor may send.",
        risk="A route leak or a misconfigured peer can exhaust the router's memory and spread to its other peers.",
        steps=(
            "From 'show ip bgp summary', note how many prefixes each neighbor sends today.",
            "Set a maximum-prefix limit with headroom and a warning threshold on each neighbor ({routes_where}).",
        ),
        where="routes",
        verify="'show ip bgp neighbors' shows the limit. Then " + _RESCAN,
        caution="Without 'restart' the session stays down when the limit is hit; size limits generously for transit and full-table peers.",
    ),
    "FRR-ROUTE-006": Playbook(
        action="Filter the routes accepted from each eBGP neighbor.",
        risk="The router installs anything the neighbor advertises, so a mistake or compromise there can redirect traffic.",
        steps=(
            "List the prefixes each neighbor is entitled to send (from the contract, the IRR or current state).",
            "Build an inbound prefix-list or route-map that permits them and rejects bogons, your own prefixes and the default route unless wanted.",
            "Apply it inbound on the neighbor and soft-reset the session ({routes_where}).",
        ),
        where="routes",
        verify="'show ip bgp neighbors <ip> received-routes' versus 'routes' shows only the permitted prefixes installed. Then " + _RESCAN,
        caution="A too-narrow filter withdraws reachability at once; compare accepted prefixes before and after in the change window.",
    ),
    "FRR-ROUTE-007": Playbook(
        action="Make the routing protocol passive by default.",
        risk="Hellos on user and server segments let any host there see the topology and try to form an adjacency.",
        steps=(
            "List the interfaces that face other routers.",
            "Set passive-interface default and re-enable only those interfaces ({routes_where}).",
        ),
        where="routes",
        verify="'show ip protocols' lists the passive interfaces and every expected neighbor is still up. Then " + _RESCAN,
        caution="Any adjacency on an interface left passive drops; confirm the neighbor list before and after.",
    ),
    "FRR-SERVICE-007": Playbook(
        action="Drop source-routed packets.",
        risk="A sender can steer packets around filtering devices or make spoofed traffic appear to arrive over a trusted path.",
        steps=("Disable IP source routing globally ({interfaces_where}).",),
        where="interfaces",
        verify=_RESCAN,
        caution="No legitimate application on a modern network depends on source routing.",
    ),
    "FRR-SERVICE-008": Playbook(
        action="Turn off the unneeded network services.",
        risk="Each listening service is attack surface; small servers can be abused for amplification and finger/identd disclose information.",
        steps=("Disable each service listed in the evidence ({admin_settings_where}).",),
        where="admin_settings",
        verify=_RESCAN,
        caution="Check nothing boots from this device over BOOTP before turning the BOOTP server off.",
    ),
    "FRR-INTF-005": Playbook(
        action="Stop sending ICMP redirects from layer-3 interfaces.",
        risk="Redirects reveal topology and let a sender learn other paths; generating them also costs CPU.",
        steps=("Disable ICMP redirects on each listed interface ({interfaces_where}).",),
        where="interfaces",
        verify=_RESCAN,
        caution="Hosts that relied on a redirect to reach a second router on the same segment need a correct route instead.",
    ),
    "FRR-INTF-006": Playbook(
        action="Stop forwarding directed broadcasts.",
        risk="The interface can be used to amplify a spoofed ping into a flood from every host on the subnet.",
        steps=("Remove directed-broadcast forwarding from each listed interface ({interfaces_where}).",),
        where="interfaces",
        verify=_RESCAN,
        caution="Wake-on-LAN tools sometimes rely on it; use a helper address scoped to the WoL port instead.",
    ),
    "FRR-INTF-007": Playbook(
        action="Turn off proxy ARP on layer-3 interfaces.",
        risk="The device answers ARP for other networks, extending the layer-2 trust boundary and aiding ARP spoofing.",
        steps=(
            "Check for hosts with a wrong subnet mask or no default gateway that rely on proxy ARP.",
            "Disable proxy ARP on each listed interface ({interfaces_where}).",
        ),
        where="interfaces",
        verify=_RESCAN,
        caution="Misconfigured hosts that depended on it lose off-subnet reachability; fix their mask or gateway first.",
    ),
    "FRR-MGMT-013": Playbook(
        action="Rate-limit traffic to the device's control plane.",
        risk="A flood addressed to the device can exhaust its CPU and drop routing adjacencies and management access.",
        steps=(
            "Classify traffic to the device: routing protocols, management (SSH, SNMP, NTP, TACACS+), ICMP and everything else.",
            "Build a control-plane policy that rate-limits each class, starting in monitor mode, and apply it ({admin_settings_where}).",
        ),
        where="admin_settings",
        verify="'show policy-map control-plane' shows matches in each class and no drops of routing or management traffic. Then " + _RESCAN,
        caution="A class sized too small drops routing hellos; measure normal rates before enforcing.",
    ),
    "FRR-MGMT-014": Playbook(
        action="Detect and clear dead administrative sessions.",
        risk="Sessions whose client disappeared hold VTY lines until they time out and can lock administrators out.",
        steps=("Enable TCP keepalives for incoming and outgoing sessions ({admin_settings_where}).",),
        where="admin_settings",
        verify=_RESCAN,
        caution="None in practice; the keepalives are small and infrequent.",
    ),
    "FRR-AUTH-013": Playbook(
        action="Replace the weakly stored privileged password with a hashed secret.",
        risk="Anyone who sees the configuration or a backup recovers the privileged password and takes full control.",
        steps=(
            "Store a new privileged password in the password vault.",
            "Set it as a hashed secret (type 9 or 8) and remove the old weak form ({password_where}).",
            "Rotate the old value everywhere it was reused, since backups already contain it.",
        ),
        where="password",
        verify="'show running-config | include enable' shows only 'enable secret 9'. Then " + _RESCAN,
        caution="Keep a console session open while changing it, in case the new secret is mistyped.",
    ),
    "FRR-AUTH-014": Playbook(
        action="Turn on password encryption for stored secrets.",
        risk="Passwords with no stronger form are stored in clear text and can be read off any copy of the configuration.",
        steps=(
            "Enable the password-encryption service ({password_where}).",
            "Move local accounts to hashed secrets (type 9 or 8); type 7 is only obfuscation.",
        ),
        where="password",
        verify=_RESCAN,
        caution="Type 7 is reversible; treat this as a minimum and keep configuration backups access-controlled.",
    ),
}

_VULN = Playbook(
    action="Check the firmware version against the vendor’s security advisories and plan an upgrade if affected.",
    risk="Firewalls are a frequent target of published vulnerabilities; an unpatched version can be exploited remotely, sometimes without credentials.",
    steps=(
        "Read the exact software version on the device.",
        "Check the vendor’s security advisories for that version (the references list them).",
        "If affected, plan the upgrade in a change window ({firmware_where}), with a configuration backup and a rollback image.",
    ),
    where="firmware",
    verify="The device runs a version with no open critical advisories. Then " + _RESCAN,
    caution="Read the upgrade path and release notes; some upgrades need an intermediate version.",
)


#: Controls planned from the catalog's own advice rather than a playbook --
#: written down so a new control without either is caught by
#: tests/test_rule_registry.py instead of silently getting the generic plan.
NO_PLAYBOOK = frozenset({
    "FRR-ADMIN-002", "FRR-ADMIN-005", "FRR-AUTH-003", "FRR-AUTH-005", "FRR-AUTH-006",
    "FRR-L2-001", "FRR-L2-002", "FRR-L2-003", "FRR-L2-004", "FRR-L2-005", "FRR-L2-006", "FRR-L2-007",
    "FRR-LOG-003", "FRR-LOG-004", "FRR-MGMT-006", "FRR-MGMT-008", "FRR-NAT-002", "FRR-PARSE-001",
    "FRR-POLICY-015", "FRR-POLICY-016", "FRR-POLICY-022", "FRR-SCOPE-001", "FRR-SERVICE-002",
    "FRR-SERVICE-003", "FRR-SNMP-002", "FRR-SNMP-003", "FRR-VPN-001", "FRR-VPN-003",
})


def has_playbook(control: str) -> bool:
    return control in _PLAYBOOKS


def _playbook_for(control: str) -> Playbook | None:
    if control in _PLAYBOOKS:
        return _PLAYBOOKS[control]
    if control.startswith(("FRR-VULN", "AKIE")):
        return _VULN
    return None


# ----- building a plan ----------------------------------------------------------------


def _control_of(finding: ExplainedFinding) -> str:
    simple = _SIMPLE_CONTROL.search(finding.id)
    if simple:
        return simple.group(0)
    if "AKIE-" in finding.id:
        return "AKIE-ADVISORY"
    match = re.search(r"\b(?:FRR-VULN-[A-Z-]+?|AKIE-[A-Z]+)(?=:|$)", finding.id)
    return match.group(0) if match else finding.id


def _policy_for(finding: ExplainedFinding, contexts: list[CommonFirewallModel]) -> tuple[SecurityPolicy | None, CommonFirewallModel | None]:
    if finding.rule_relation:
        # The rule to act on is the one that loses.
        wanted = {finding.rule_relation.later.policy_id, finding.rule_relation.later.name}
    else:
        # Ids name the rule in different places -- "ctx:CONTROL:rule-1",
        # "CONTROL:ctx:rule-1" -- and evidence locations may be prefixed
        # ("reachability.rule-1"); every part is a candidate.
        wanted: set[str] = set()
        for location in (e.location for e in finding.evidence if e.location):
            wanted.update({location, location.split(".")[-1]})
        control = _control_of(finding)
        tail = finding.id.split(control, 1)[1].lstrip(":") if control in finding.id else ""
        if tail:
            wanted.add(tail)
            wanted.update(part for part in tail.split(":") if part)
    context_name = (finding.context_name or "").lower()
    ordered = sorted(contexts, key=lambda c: (c.context_name or "").lower() != context_name)
    # A rule matches when its id is a wanted value or a colon-prefix of one
    # ("rule-1" of "rule-1:extra"), or -- for a rule pair -- its name is wanted.
    # Looked up in a per-context index; the first match in rule order wins, as
    # the scan this replaced did (it ran once per finding over every rule).
    keys = set(wanted)
    for value in wanted:
        keys.update(value[:position] for position, char in enumerate(value) if char == ":")
    for context in ordered:
        by_id, by_name = _rule_index(context)
        positions = [by_id[key] for key in keys if key in by_id]
        if finding.rule_relation is not None:
            positions += [by_name[name] for name in wanted if name in by_name]
        if positions:
            return context.security_policies[min(positions)], context
    return None, (ordered[0] if ordered else None)


_RULE_INDEX: dict[int, tuple[object, dict[str, int], dict[str, int]]] = {}


def _rule_index(context: CommonFirewallModel) -> tuple[dict[str, int], dict[str, int]]:
    """``(first position by rule id, first position by rule name)`` for one context."""
    cached = _RULE_INDEX.get(id(context))
    if cached is not None and cached[0] is context:
        return cached[1], cached[2]
    by_id: dict[str, int] = {}
    by_name: dict[str, int] = {}
    for position, policy in enumerate(context.security_policies):
        by_id.setdefault(policy.id, position)
        by_name.setdefault(policy.name, position)
    if len(_RULE_INDEX) > 64:
        _RULE_INDEX.clear()
    _RULE_INDEX[id(context)] = (context, by_id, by_name)
    return by_id, by_name


def _first_sentence(text: str) -> str:
    text = (text or "").strip()
    match = re.match(r"(.+?[.!?])(\s|$)", text)
    return match.group(1) if match else text


def _dedupe_standards(finding: ExplainedFinding) -> list[ComplianceMapping]:
    seen, out = set(), []
    for item in finding.compliance:
        key = (item.framework.lower(), item.control.lower())
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _dedupe_references(finding: ExplainedFinding, vendor: str) -> list[Reference]:
    seen, out = set(), []
    for ref in finding.references:
        title = (ref.title or "").strip()
        if not title or "{" in title:
            continue  # an unfilled catalog template, not a reference
        host = re.sub(r"^https?://(www\.)?", "", ref.url or "").split("/")[0].lower()
        owner = next((v for h, v in _VENDOR_DOC_HOSTS.items() if host.endswith(h)), None)
        if owner and owner != vendor:
            continue  # another vendor's documentation
        key = (ref.url or title).lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(ref.model_copy())
    return out


class RemediationPlanner:
    def plan(self, finding: ExplainedFinding, contexts: list[CommonFirewallModel], vendor: str) -> RemediationPlan:
        control = _control_of(finding)
        policy, context = _policy_for(finding, contexts)
        # FTD's running-config is ASA syntax and is read by the ASA parser, but
        # the device is changed from its manager: ASDM does not run on it.
        if vendor == "cisco_asa" and any(is_ftd(context.device_type) for context in contexts):
            vendor = "cisco_firepower"
        facts = _Facts(vendor=vendor, finding=finding, policy=policy, context=context)
        values = facts.values()
        for topic in _GENERIC_WHERE:
            values[f"{topic}_where"] = facts.where(topic)
        book = _playbook_for(control)
        if control == "FRR-POLICY-003" and finding.rule_relation is not None:
            book = _PLAYBOOKS.get(f"{control}:{finding.rule_relation.verdict_kind}", book)
        rule_scoped = book is not None and ("{rule" in book.action or book.where in {"rules", "rule_logging"})
        if book is not None and rule_scoped and policy is None and not finding.rule_relation and "{rule" in book.action:
            # A rule playbook needs its rule; without it the plan would say
            # "this rule" throughout. Use the finding's own words instead.
            book = None
        if book is None:
            advice = finding.rule_advice or finding.recommendation
            return RemediationPlan(
                control=control,
                action=_first_sentence(advice),
                business_risk=finding.impact or finding.description,
                steps=[advice, "Agree the change with the owner of the affected system and schedule it in a change window."],
                where=values.get("rules_where") if policy else "",
                vendor=_VENDOR_NAMES.get(vendor, ""),
                verify=_RESCAN,
                caution="",
                standards=_dedupe_standards(finding),
                references=_dedupe_references(finding, vendor),
                specific=False,
            )
        steps = [_fill(step, values) for step in book.steps]
        # The rule's own advice (which service to swap, which part is too
        # broad) comes first where FRR could write it.
        if finding.rule_advice and control not in {"FRR-POLICY-003", "FRR-POLICY-012", "FRR-POLICY-013"}:
            steps.insert(0, f"For this rule: {finding.rule_advice}")
        return RemediationPlan(
            control=control,
            action=_fill(book.action, values),
            business_risk=_fill(book.risk, values),
            steps=steps,
            where=_fill(facts.where(book.where), values),
            vendor=_VENDOR_NAMES.get(vendor, ""),
            verify=_fill(book.verify, values),
            caution=_fill(book.caution, values),
            standards=_dedupe_standards(finding),
            references=_dedupe_references(finding, vendor),
            specific=True,
        )

    def attach(self, result: ReviewResult) -> ReviewResult:
        """Every finding with its plan; plans already present are kept."""
        contexts = result.inventory_contexts or [result.inventory]
        if all(f.remediation is not None for f in result.findings):
            return result
        findings = [
            f if f.remediation is not None else f.model_copy(update={"remediation": self.plan(f, contexts, result.vendor)})
            for f in result.findings
        ]
        return result.model_copy(update={"findings": findings})
