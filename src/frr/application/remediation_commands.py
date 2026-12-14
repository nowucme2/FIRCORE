"""Platform commands for the class of change a finding asks for.

Nipper closes each finding with a vendor block -- "Policy rules can be deleted
on Fortinet FortiOS devices using the following commands" -- and it is the part
that turns a finding into a change request. A recommendation phrased as
"restrict the source to the hosts that need the access" is correct and still
leaves the engineer to work out the syntax on the platform in front of them.

Commands are keyed on the *subject* of the control rather than on each control
id, because the syntax for editing a rule is the same whether the rule is too
broad, unlogged or shadowed. They are deliberately generic: this is where to
make the change, not a generated configuration. Nothing here is executed.
"""

from dataclasses import dataclass

from frr.domain.common_model import FirewallVendor


@dataclass(frozen=True)
class RemediationGuide:
    subject: str
    intro: str
    #: Vendor label -> the commands or GUI path that makes the change.
    commands: dict[str, list[str]]


#: Control-id prefix -> subject. The longest matching prefix wins, so a more
#: specific family can be added later without disturbing the general one.
_SUBJECT_BY_PREFIX = {
    "FRR-POLICY": "rule",
    "FRR-FLOW": "rule",
    "FRR-FILTER": "rule",
    "FRR-LOG": "rule-logging",
    "FRR-OBJECT": "object",
    "FRR-SERVICE": "object",
    "FRR-INTF": "interface",
    "FRR-VLAN": "interface",
    "FRR-L2": "switchport",
    "FRR-MGMT": "management",
    "FRR-ADMIN": "admin-session",
    "FRR-AUTH": "password-policy",
    "FRR-AAA": "aaa",
    "FRR-SNMP": "snmp",
    "FRR-NTP": "ntp",
    "FRR-BANNER": "banner",
    "FRR-VPN": "vpn",
    "FRR-ROUTE": "route",
    # Rule usage (hit counts): the change is to disable or delete a rule after
    # its owner confirms, which no pasted command should do on its own.
    "FRR-USAGE": None,
    # Exact ids, where the family's block would state the wrong change. A
    # control mapped to ``None`` deliberately publishes no commands: the
    # module's rule is that a wrong command is worse than none, because
    # somebody will paste it.
    "FRR-ROUTE-003": "ospf",
    "FRR-POLICY-005": "rule-logging",
    "FRR-VLAN-002": "rule",
    "FRR-INTF-003": "switchport",
    "FRR-SERVICE-002": "device-service",
    "FRR-SERVICE-003": "device-service",
    "FRR-ADMIN-002": None,
    "FRR-AUTH-003": None,
    "FRR-AUTH-006": None,
    "FRR-LOG-003": None,
    # Tier 1 (2026-09-30). Their families' blocks describe other changes --
    # FRR-MGMT's is about clear-text services, FRR-POLICY's about narrowing a
    # rule's addresses -- so each states its own.
    "FRR-SPOOF-001": "anti-spoofing",
    "FRR-SPOOF-002": "rule",
    "FRR-POLICY-025": "ips",
    "FRR-POLICY-026": "rule-description",
    "FRR-POLICY-027": "rule",
    "FRR-SNMP-004": "snmp",
    "FRR-MGMT-009": "admin-crypto",
    "FRR-DOS-001": "dos",
    "FRR-ROUTE-004": "routing-auth",
    "FRR-ZONE-001": "intrazone",
    "FRR-AAA-002": "aaa-accounting",
    # Tier 2 (2026-10-01): each states its own change.
    "FRR-VPN-004": "sslvpn-tls",
    "FRR-RESILIENCE-002": "ha-monitor",
    "FRR-LOG-005": "log-encryption",
    "FRR-SERVICE-004": "usb-auto-install",
    "FRR-AUTH-011": "password-recovery",
    "FRR-AUTH-012": "master-passphrase",
    "FRR-SERVICE-005": "dns-guard",
    "FRR-INTF-004": "proxy-arp",
    "FRR-MGMT-010": "icmp-to-device",
    "FRR-LOG-006": "log-identity",
    "FRR-MGMT-011": "permitted-ip",
    "FRR-SERVICE-006": "content-updates",
    "FRR-POLICY-028": "web-app-control",
    "FRR-POLICY-029": "app-any",
    "FRR-POLICY-030": "app-default",
    # Switch / router controls (2026-12-10).
    "FRR-L2-008": "dhcp-snooping",
    "FRR-L2-009": "arp-inspection",
    "FRR-L2-010": "storm-control",
    "FRR-L2-011": "vtp",
    "FRR-L2-012": "native-vlan",
    "FRR-L2-013": "access-vlan",
    "FRR-L2-014": "trunk-allowed",
    "FRR-L2-015": "ip-source-guard",
    "FRR-ROUTE-005": "bgp-max-prefix",
    "FRR-ROUTE-006": "bgp-inbound-filter",
    "FRR-ROUTE-007": "passive-interface",
    "FRR-SERVICE-007": "source-route",
    "FRR-SERVICE-008": "legacy-services",
    "FRR-INTF-005": "icmp-redirects",
    "FRR-INTF-006": "directed-broadcast",
    "FRR-INTF-007": "proxy-arp-routed",
    "FRR-MGMT-013": "copp",
    "FRR-MGMT-014": "tcp-keepalives",
    "FRR-AUTH-013": "enable-secret",
    "FRR-AUTH-014": "password-encryption",
    # Tier 3 manual items: the commands that settle them are in the assessor
    # task (manual_validation.py); there is no configuration change to publish.
    "FRR-REVIEW": None,
    "FRR-FIRMWARE": None,
    "FRR-ADMIN-006": None,
    "FRR-MGMT-012": None,
    # Families with no device change to publish: the finding is about the
    # export, a certificate store, reachability or HA design, not one command.
    "FRR-CERT": None,
    "FRR-NAT": None,
    "FRR-PARSE": None,
    "FRR-REACH": None,
    "FRR-RESILIENCE": None,
    "FRR-SCOPE": None,
}

GUIDES: dict[str, RemediationGuide] = {
    "rule": RemediationGuide(
        subject="rule",
        intro="Filter rules are edited or removed on this platform as follows.",
        commands={
            "Fortinet FortiOS": [
                "config firewall policy",
                "    edit <policy-id>",
                '        set srcaddr "<address-object>"',
                '        set dstaddr "<address-object>"',
                '        set service "<service-object>"',
                "    next",
                "end",
                "# to remove the rule entirely: config firewall policy / delete <policy-id>",
            ],
            "Cisco ASA": [
                "access-list <name> line <n> extended permit <proto> <src> <dst> eq <port>",
                "no access-list <name> line <n> extended permit ...   ! removes the entry",
                "clear configure access-list <name>                   ! removes the whole list",
            ],
            "Cisco IOS / NX-OS": [
                "ip access-list extended <name>",
                "    <sequence> permit <proto> <src> <dst> eq <port>",
                "    no <sequence>          ! removes that entry only",
                "end",
            ],
            "Palo Alto PAN-OS": [
                "set rulebase security rules <rule> source <address-object>",
                "set rulebase security rules <rule> destination <address-object>",
                "set rulebase security rules <rule> service <service-object>",
                "delete rulebase security rules <rule>",
            ],
            "Sophos SFOS": [
                "Protect > Rules and policies > Firewall rules: edit the rule and narrow Source, "
                "Destination and Services, or delete it.",
            ],
            "pfSense / OPNsense": [
                "Firewall > Rules > <interface>: edit the rule and set Source, Destination and "
                "Destination port range, or delete it. Apply changes to reload the ruleset.",
            ],
            "Juniper SRX": [
                "set security policies from-zone <a> to-zone <b> policy <name> match source-address <object>",
                "delete security policies from-zone <a> to-zone <b> policy <name>",
                "commit",
            ],
        },
    ),
    "rule-logging": RemediationGuide(
        subject="rule logging",
        intro="Logging is enabled per rule, and separately for the traffic no rule matches.",
        commands={
            "Fortinet FortiOS": [
                "config firewall policy",
                "    edit <policy-id>",
                "        set logtraffic all",
                "    next",
                "end",
            ],
            "Cisco ASA": ["access-list <name> extended deny ip any any log"],
            "Cisco IOS / NX-OS": ["ip access-list extended <name>", "    deny ip any any log"],
            "Palo Alto PAN-OS": ["set rulebase security rules <rule> log-end yes"],
            "Sophos SFOS": ["Edit the rule and enable Log firewall traffic."],
            "pfSense / OPNsense": ["Edit the rule and tick Log packets that are handled by this rule."],
        },
    ),
    "object": RemediationGuide(
        subject="address and service object",
        intro="Unused or overly broad objects are edited or removed here.",
        commands={
            "Fortinet FortiOS": [
                "config firewall address / edit <name> / set subnet <network> <mask> / next / end",
                "config firewall service custom / edit <name> / set tcp-portrange <ports> / next / end",
                "# delete <name> inside either block removes the object once nothing references it",
            ],
            "Cisco ASA": [
                "object network <name>",
                "    subnet <network> <mask>",
                "no object network <name>      ! once no rule references it",
            ],
            "Palo Alto PAN-OS": ["set address <name> ip-netmask <network>", "delete address <name>"],
        },
    ),
    "interface": RemediationGuide(
        subject="interface",
        intro="Interface addressing, zone binding and administrative access are set here.",
        commands={
            "Fortinet FortiOS": [
                "config system interface",
                "    edit <interface>",
                "        set ip <address> <mask>",
                "        set allowaccess ping https ssh",
                '        set status down            # for an interface that should not be in service',
                "    next",
                "end",
            ],
            "Cisco IOS / NX-OS": [
                "interface <name>",
                "    ip address <address> <mask>",
                "    shutdown          ! for a port that should not be in service",
            ],
            "Cisco ASA": ["interface <name>", "    nameif <zone>", "    ip address <address> <mask>", "    shutdown"],
            "Sophos SFOS": ["Configure > Network > Interfaces: set the address and zone, or disable the port."],
        },
    ),
    "switchport": RemediationGuide(
        subject="switch port",
        intro="Layer-2 protection is applied per port, with a device-wide default where the platform supports one.",
        commands={
            "Cisco IOS / NX-OS": [
                "spanning-tree portfast edge default",
                "spanning-tree portfast edge bpduguard default",
                "spanning-tree loopguard default",
                "interface <name>",
                "    switchport mode access",
                "    switchport nonegotiate",
                "    spanning-tree guard root",
                "    switchport port-security",
            ],
        },
    ),
    "management": RemediationGuide(
        subject="management service",
        intro="Cleartext administrative services are disabled and the encrypted ones restricted to a management network.",
        commands={
            "Fortinet FortiOS": [
                "config system global",
                "    set admin-telnet disable",
                "    set admin-https-redirect enable",
                "end",
                "config system interface / edit <interface> / set allowaccess ping https ssh / next / end",
                "config system admin / edit <user> / set trusthost1 <network> <mask> / next / end",
            ],
            "Cisco ASA": [
                "no telnet 0.0.0.0 0.0.0.0 <interface>",
                "no http 0.0.0.0 0.0.0.0 <interface>",
                "ssh <management-network> <mask> <interface>",
                "ssh version 2",
            ],
            "Cisco IOS / NX-OS": [
                "no ip http server",
                "ip http secure-server",
                "line vty 0 4",
                "    transport input ssh",
                "    access-class <management-acl> in",
            ],
            "Sophos SFOS": ["Administration > Device access: clear HTTP and Telnet for every zone."],
        },
    ),
    "admin-session": RemediationGuide(
        subject="administrative session",
        intro="Idle timeouts are set device-wide and, on the CLI platforms, per administrative line.",
        commands={
            "Fortinet FortiOS": [
                "config system global",
                "    set admintimeout <minutes>",
                "end",
            ],
            "Cisco ASA": ["console timeout <minutes>", "ssh timeout <minutes>", "http server idle-timeout <minutes>"],
            "Cisco IOS / NX-OS": [
                "line console 0",
                "    exec-timeout <minutes> 0",
                "line vty 0 4",
                "    exec-timeout <minutes> 0",
            ],
        },
    ),
    "password-policy": RemediationGuide(
        subject="password policy",
        intro="Password strength, ageing and expiry warning are configured here.",
        commands={
            "Fortinet FortiOS": [
                "config system password-policy",
                "    set status enable",
                "    set minimum-length 14",
                "    set min-lower-case-letter 1",
                "    set min-upper-case-letter 1",
                "    set min-number 1",
                "    set min-non-alphanumeric 1",
                "    set expire-day 90",
                "    set expire-status enable",
                "end",
            ],
            "Cisco IOS / NX-OS": [
                "security passwords min-length 14",
                "service password-encryption",
                "username <name> algorithm-type sha256 secret <password>",
            ],
            "Cisco ASA": ["password-policy minimum-length 14", "password-policy lifetime 90"],
        },
    ),
    "aaa": RemediationGuide(
        subject="centralized authentication",
        intro="Administrative authentication is moved to the approved identity source.",
        commands={
            "Fortinet FortiOS": [
                "config user radius / edit <name> / set server <address> / next / end",
                "config user group / edit <group> / set member <name> / next / end",
                "config system admin / edit <user> / set remote-auth enable / next / end",
            ],
            "Cisco IOS / NX-OS": [
                "aaa new-model",
                "aaa authentication login default group tacacs+ local",
                "aaa authorization exec default group tacacs+ local",
            ],
            "Cisco ASA": ["aaa-server <group> protocol tacacs+", "aaa authentication ssh console <group> LOCAL"],
        },
    ),
    "snmp": RemediationGuide(
        subject="SNMP",
        intro="SNMPv1/v2c communities are removed and v3 configured with authentication and privacy.",
        commands={
            "Fortinet FortiOS": [
                "config system snmp community / delete <index>        # removes a v1/v2c community",
                "config system snmp user",
                "    edit <name>",
                "        set security-level auth-priv",
                "        set auth-proto sha256",
                "        set priv-proto aes256",
                "    next",
                "end",
            ],
            "Cisco IOS / NX-OS": [
                "no snmp-server community <community>",
                "snmp-server group <group> v3 priv read <view>",
                "snmp-server user <user> <group> v3 auth sha <key> priv aes 256 <key>",
            ],
            "Cisco ASA": ["no snmp-server community <community>", "snmp-server user <user> <group> v3 auth sha256 <key> priv aes 256 <key>"],
        },
    ),
    "ntp": RemediationGuide(
        subject="time synchronization",
        intro="Approved time sources are configured, authenticated where the standard requires it.",
        commands={
            "Fortinet FortiOS": [
                "config system ntp",
                "    set ntpsync enable",
                "    set type custom",
                "    config ntpserver / edit 1 / set server <address> / next / end",
                "end",
            ],
            "Cisco IOS / NX-OS": [
                "ntp authenticate",
                "ntp authentication-key 1 md5 <key>",
                "ntp trusted-key 1",
                "ntp server <address> key 1",
            ],
            "Cisco ASA": ["ntp authenticate", "ntp trusted-key 1", "ntp server <address> key 1"],
        },
    ),
    "banner": RemediationGuide(
        subject="banner",
        intro="The approved legal wording is applied to every administrative access path.",
        commands={
            "Fortinet FortiOS": [
                "config system global",
                "    set pre-login-banner enable",
                "    set post-login-banner enable",
                "end",
                "config system replacemsg admin pre_admin-disclaimer-text",
                '    set buffer "<approved text>"',
                "end",
            ],
            "Cisco IOS / NX-OS": ["banner login ^C <approved text> ^C", "banner exec ^C <approved text> ^C"],
            "Cisco ASA": ["banner login <approved text>", "banner exec <approved text>"],
        },
    ),
    "vpn": RemediationGuide(
        subject="VPN",
        intro=(
            "Proposal sets are shared, so changing one here can affect every tunnel that references "
            "it. Confirm which tunnels use the profile before editing."
        ),
        commands={
            "Fortinet FortiOS": [
                "config vpn ipsec phase1-interface",
                "    edit <name>",
                "        set proposal aes256-sha512",
                "        set dhgrp 20 21",
                "        set keylife 28800",
                "    next",
                "end",
                "# check what is actually running first: get vpn ike gateway; diagnose vpn tunnel list",
            ],
            "Cisco IOS / NX-OS": [
                "crypto ikev2 proposal <name>",
                "    encryption aes-cbc-256",
                "    integrity sha512",
                "    group 21",
                "no crypto isakmp policy <n>      ! removes a legacy IKEv1 policy",
            ],
            "Cisco ASA": [
                "crypto ikev2 policy <n>",
                "    encryption aes-256",
                "    integrity sha512",
                "    group 21",
                "    prf sha512",
            ],
        },
    ),
    "route": RemediationGuide(
        subject="routing",
        intro="Static routes and their egress interfaces are set here.",
        commands={
            "Fortinet FortiOS": [
                "config router static",
                "    edit <id>",
                "        set dst <network> <mask>",
                "        set gateway <next-hop>",
                "        set device <interface>",
                "    next",
                "end",
            ],
            "Cisco IOS / NX-OS": ["ip route <network> <mask> <interface> <next-hop>"],
            "Cisco ASA": ["route <interface> <network> <mask> <next-hop>"],
        },
    ),
    "ospf": RemediationGuide(
        subject="OSPF link-state database",
        intro="The bound on the link-state database is set in the OSPF process.",
        commands={
            "Fortinet FortiOS": [
                "config router ospf",
                "    set database-overflow enable",
                "    set database-overflow-max-lsas <limit>",
                "end",
            ],
            "Cisco IOS / NX-OS": [
                "router ospf <process-id>",
                "    max-lsa <limit>",
            ],
        },
    ),
    "anti-spoofing": RemediationGuide(
        subject="anti-spoofing",
        intro="Reverse-path (source address) verification is enabled per interface.",
        commands={
            "Fortinet FortiOS": [
                "config system interface",
                "    edit <wan-interface>",
                "        set src-check enable",
                "    next",
                "end",
            ],
            "Cisco ASA": ["ip verify reverse-path interface <outside-nameif>"],
        },
    ),
    "ips": RemediationGuide(
        subject="intrusion prevention",
        intro="An intrusion prevention profile is attached to each rule that carries internet traffic.",
        commands={
            "Fortinet FortiOS": [
                "config firewall policy",
                "    edit <policy-id>",
                "        set utm-status enable",
                "        set ips-sensor <ips-sensor>",
                "    next",
                "end",
            ],
            "Palo Alto PAN-OS": [
                "set rulebase security rules <rule> profile-setting group <security-profile-group>",
                "# or: set rulebase security rules <rule> profile-setting profiles vulnerability <profile>",
            ],
        },
    ),
    "rule-description": RemediationGuide(
        subject="rule description",
        intro="The business reason is recorded on the rule itself.",
        commands={
            "Fortinet FortiOS": [
                "config firewall policy",
                "    edit <policy-id>",
                '        set comments "<owner> / <purpose> / <change-ref>"',
                "    next",
                "end",
            ],
            "Palo Alto PAN-OS": ['set rulebase security rules <rule> description "<owner> / <purpose> / <change-ref>"'],
            "Cisco ASA": ["access-list <acl> line <n> remark <owner> / <purpose> / <change-ref>"],
        },
    ),
    "admin-crypto": RemediationGuide(
        subject="management cryptography",
        intro="Administration is limited to SSH version 2 and TLS 1.2 or later.",
        commands={
            "Fortinet FortiOS": [
                "config system global",
                "    set admin-https-ssl-versions tlsv1-2 tlsv1-3",
                "    set strong-crypto enable",
                "    set admin-ssh-v1 disable",
                "end",
            ],
            "Cisco ASA": [
                "ssh version 2",
                "ssl server-version tlsv1.2",
            ],
        },
    ),
    "dos": RemediationGuide(
        subject="DoS protection",
        intro="Flood and scan protection is applied to the internet-facing interface or zone.",
        commands={
            "Fortinet FortiOS": [
                "config firewall DoS-policy",
                "    edit 0",
                '        set name "wan-dos"',
                "        set interface <wan-interface>",
                '        set srcaddr "all"',
                '        set dstaddr "all"',
                '        set service "ALL"',
                "        # then enable the tcp_syn_flood, udp_flood, icmp_flood and port-scan anomalies",
                "    next",
                "end",
            ],
            "Palo Alto PAN-OS": [
                "set network profiles zone-protection-profile <profile> flood tcp-syn enable yes",
                "set zone <internet-zone> network zone-protection-profile <profile>",
            ],
            "Cisco ASA": [
                "threat-detection basic-threat",
                "threat-detection statistics tcp-intercept rate-interval 30 burst-rate 400 average-rate 200",
            ],
        },
    ),
    "routing-auth": RemediationGuide(
        subject="routing authentication",
        intro="Each routing adjacency is authenticated on both peers.",
        commands={
            "Fortinet FortiOS": [
                "config router bgp",
                "    config neighbor",
                "        edit <neighbor-ip>",
                "            set password <shared-secret>",
                "        next",
                "    end",
                "end",
                "# OSPF: config router ospf / config ospf-interface / edit <name> / set authentication md5 / set md5-keys ...",
            ],
            "Cisco ASA": [
                "router bgp <asn>",
                "    neighbor <neighbor-ip> password <shared-secret>",
                "router ospf <process-id>",
                "    area <area-id> authentication message-digest",
                "interface <interface>",
                "    ospf message-digest-key 1 md5 <key>",
            ],
        },
    ),
    "intrazone": RemediationGuide(
        subject="intra-zone traffic",
        intro="Traffic between a zone's members is denied unless a rule allows it.",
        commands={
            "Fortinet FortiOS": [
                "config system zone",
                "    edit <zone>",
                "        set intrazone deny",
                "    next",
                "end",
            ],
        },
    ),
    "aaa-accounting": RemediationGuide(
        subject="command accounting",
        intro="Administrator commands are authorized by, and recorded on, the TACACS+ server.",
        commands={
            "Cisco ASA": [
                "aaa authorization command <tacacs-group> LOCAL",
                "aaa accounting command <tacacs-group>",
            ],
        },
    ),
    "device-service": RemediationGuide(
        subject="device service",
        intro="Services the device runs for itself are switched off here.",
        commands={
            "Cisco IOS / NX-OS": [
                "no ip domain-lookup",
                "no cdp run",
            ],
        },
    ),
    # ----- Tier 2 (2026-10-01) -----
    "sslvpn-tls": RemediationGuide(
        subject="SSL-VPN protocol floor",
        intro="The SSL-VPN minimum protocol is set under the SSL-VPN settings.",
        commands={"Fortinet FortiOS": ["config vpn ssl settings", "    set ssl-min-proto-ver tls1-2", "end"]},
    ),
    "ha-monitor": RemediationGuide(
        subject="HA interface monitoring",
        intro="Monitored interfaces are listed in the HA settings.",
        commands={"Fortinet FortiOS": ["config system ha", '    set monitor "<port1>" "<port2>"', "end"]},
    ),
    "log-encryption": RemediationGuide(
        subject="encrypted log transport",
        intro="Syslog over TLS is set per log destination.",
        commands={
            "Fortinet FortiOS": [
                "config log syslogd setting",
                "    set mode reliable",
                "    set enc-algorithm high",
                "    set certificate <client-certificate>",
                "end",
            ],
        },
    ),
    "usb-auto-install": RemediationGuide(
        subject="USB auto-install",
        intro="USB auto-install is a global setting.",
        commands={
            "Fortinet FortiOS": [
                "config system auto-install",
                "    set auto-install-config disable",
                "    set auto-install-image disable",
                "end",
            ],
        },
    ),
    "password-recovery": RemediationGuide(
        subject="password recovery",
        intro="Password recovery is a global service setting.",
        commands={"Cisco ASA": ["no service password-recovery"]},
    ),
    "master-passphrase": RemediationGuide(
        subject="stored-secret encryption",
        intro="A master passphrase protects stored secrets with AES.",
        commands={"Cisco ASA": ["key config-key password-encryption <master-passphrase>", "password encryption aes", "write memory"]},
    ),
    "dns-guard": RemediationGuide(
        subject="DNS guard",
        intro="DNS guard is a global setting, on by default.",
        commands={"Cisco ASA": ["dns-guard"]},
    ),
    "proxy-arp": RemediationGuide(
        subject="proxy ARP",
        intro="Proxy ARP is turned off per interface.",
        commands={"Cisco ASA": ["sysopt noproxyarp <outside-nameif>"]},
    ),
    "icmp-to-device": RemediationGuide(
        subject="ICMP to the firewall",
        intro="ICMP to the firewall's own interfaces is controlled per interface, first match wins.",
        commands={
            "Cisco ASA": [
                "icmp permit any echo-reply <outside-nameif>",
                "icmp permit any unreachable <outside-nameif>",
                "icmp permit any time-exceeded <outside-nameif>",
                "icmp deny any <outside-nameif>",
            ],
        },
    ),
    "log-identity": RemediationGuide(
        subject="log record identity",
        intro="Timestamps and device identity are global logging settings.",
        commands={"Cisco ASA": ["logging timestamp", "logging device-id hostname"]},
    ),
    "permitted-ip": RemediationGuide(
        subject="management permitted IPs",
        intro="Permitted IP addresses are set on the management interface.",
        commands={
            "Palo Alto PAN-OS": [
                "set deviceconfig system permitted-ip <admin-subnet>",
                "set deviceconfig system permitted-ip <monitoring-subnet>",
                "commit",
            ],
        },
    ),
    "content-updates": RemediationGuide(
        subject="content update schedule",
        intro="Each content type has its own recurring schedule.",
        commands={
            "Palo Alto PAN-OS": [
                "set deviceconfig system update-schedule threats recurring daily at 01:00 action download-and-install",
                "set deviceconfig system update-schedule anti-virus recurring hourly at 15 action download-and-install",
                "set deviceconfig system update-schedule wildfire recurring every-min action download-and-install",
                "commit",
            ],
        },
    ),
    "web-app-control": RemediationGuide(
        subject="web filter and application control",
        intro="Security profiles are attached per rule.",
        commands={
            "Fortinet FortiOS": [
                "config firewall policy",
                "    edit <policy-id>",
                "        set utm-status enable",
                "        set webfilter-profile <web-filter>",
                "        set application-list <app-sensor>",
                "    next",
                "end",
            ],
        },
    ),
    "app-any": RemediationGuide(
        subject="rule applications",
        intro="Applications are set per security rule.",
        commands={
            "Palo Alto PAN-OS": [
                "set rulebase security rules <rule> application [ <app1> <app2> ]",
                "set rulebase security rules <rule> service application-default",
                "commit",
            ],
        },
    ),
    "app-default": RemediationGuide(
        subject="rule service",
        intro="The service is set per security rule.",
        commands={"Palo Alto PAN-OS": ["set rulebase security rules <rule> service application-default", "commit"]},
    ),
}


#: Vendor -> the label used in the guides above. A vendor with no entry falls
#: back to showing every platform, which is better than showing none.
_VENDOR_LABEL = {
    FirewallVendor.FORTINET: "Fortinet FortiOS",
    FirewallVendor.CISCO_ASA: "Cisco ASA",
    FirewallVendor.CISCO_IOS: "Cisco IOS / NX-OS",
    FirewallVendor.CISCO_FIREPOWER: "Cisco ASA",
    FirewallVendor.PALO_ALTO: "Palo Alto PAN-OS",
    FirewallVendor.SOPHOS: "Sophos SFOS",
    FirewallVendor.PFSENSE: "pfSense / OPNsense",
    FirewallVendor.OPNSENSE: "pfSense / OPNsense",
    FirewallVendor.JUNIPER_SRX: "Juniper SRX",
    FirewallVendor.ARISTA_EOS: "Arista EOS",
    FirewallVendor.HUAWEI_VRP: "Huawei VRP",
    FirewallVendor.ARUBA: "Aruba / HPE switch",
    FirewallVendor.JUNIPER_JUNOS: "Juniper Junos (EX/MX)",
}


def subject_for(control_id: str) -> str | None:
    """The remediation subject for this control, longest match first.

    The map is keyed by family prefix with exact control ids overriding it.
    Selection used to be first-match in dict order while the contract claimed
    longest-match, so an exact id could only win by being inserted above its
    own family -- which is how ``FRR-ROUTE-003`` (an OSPF link-state database
    limit) came to publish ``config router static`` as its fix.
    """
    for prefix in sorted(_SUBJECT_BY_PREFIX, key=len, reverse=True):
        if control_id.startswith(prefix):
            return _SUBJECT_BY_PREFIX[prefix]
    return None


def subject_decision(control_id: str) -> tuple[str | None, str | None]:
    """How this control's subject was decided: ``("exact"|"family"|None, subject)``.

    ``None`` as the first item means nothing is written down for it -- neither
    its id nor its family -- which tests/test_rule_registry.py reports.
    """
    if control_id in _SUBJECT_BY_PREFIX:
        return "exact", _SUBJECT_BY_PREFIX[control_id]
    for prefix in sorted(_SUBJECT_BY_PREFIX, key=len, reverse=True):
        if control_id.startswith(prefix):
            return "family", _SUBJECT_BY_PREFIX[prefix]
    return None, None


def commands_for(control_id: str, vendor: str) -> tuple[str, list[str]] | None:
    """The intro and command lines for this control on this vendor, if known.

    Returns ``None`` rather than a generic block when the platform has no entry:
    a wrong command is worse than no command, because somebody will paste it.
    """
    subject = subject_for(control_id)
    if subject is None:
        return None
    guide = GUIDES.get(subject)
    if guide is None:
        return None
    try:
        label = _VENDOR_LABEL[FirewallVendor(vendor)]
    except (KeyError, ValueError):
        # An unrecognised or unidentified vendor has no syntax we can state.
        return None
    lines = guide.commands.get(label)
    if not lines:
        return None
    return f"{guide.intro} ({label})", lines


# --------------------------------------------------------------------------- #
# Switch and router platforms (2026-12-10)

_IOS = "Cisco IOS / NX-OS"

#: subject -> (intro for a subject new here, or None to extend an existing
#: guide; vendor label -> commands).  Commands are where to make the change on
#: each platform; the angle-bracket values are the engineer's to fill in.
NETWORK_DEVICE_COMMANDS: dict[str, tuple[str | None, dict[str, list[str]]]] = {
    "dhcp-snooping": ("DHCP snooping is enabled globally and per VLAN; uplinks to the DHCP servers are trusted.", {
        _IOS: ["ip dhcp snooping", "ip dhcp snooping vlan <user-vlans>", "no ip dhcp snooping information option",
               "interface <uplink>", "    ip dhcp snooping trust", "interface range <access-ports>",
               "    ip dhcp snooping limit rate 15"],
    }),
    "arp-inspection": ("Dynamic ARP Inspection is enabled per VLAN on top of DHCP snooping.", {
        _IOS: ["ip arp inspection vlan <user-vlans>", "interface <uplink>", "    ip arp inspection trust",
               "arp access-list STATIC-HOSTS", "    permit ip host <ip> mac host <mac>",
               "ip arp inspection filter STATIC-HOSTS vlan <vlan>"],
    }),
    "storm-control": ("Storm control is set on each access port.", {
        _IOS: ["interface range <access-ports>", "    storm-control broadcast level 1.00",
               "    storm-control multicast level 2.00", "    storm-control action trap"],
    }),
    "vtp": ("VTP is set per switch.", {
        _IOS: ["vtp mode transparent", "! or, where VTP is required:", "vtp version 3", "vtp password <secret> hidden",
               "vtp primary vlan  (exec mode, on the one primary server)"],
    }),
    "native-vlan": ("The native VLAN is set on both ends of each trunk.", {
        _IOS: ["vlan <unused-id>", "    name NATIVE-UNUSED", "interface <trunk>", "    switchport trunk native vlan <unused-id>",
               "! or tag the native VLAN on every trunk:", "vlan dot1q tag native"],
    }),
    "access-vlan": ("Each access port is assigned to its VLAN; unused ports are parked and shut.", {
        _IOS: ["interface <port>", "    switchport access vlan <vlan>", "! unused ports:", "interface range <unused-ports>",
               "    switchport access vlan <parking-vlan>", "    shutdown"],
    }),
    "trunk-allowed": ("Each trunk carries only the VLANs it needs.", {
        _IOS: ["interface <trunk>", "    switchport trunk allowed vlan <vlan-list>"],
    }),
    "ip-source-guard": ("IP Source Guard is enabled per access port on top of DHCP snooping.", {
        _IOS: ["interface range <access-ports>", "    ip verify source", "ip source binding <mac> vlan <vlan> <ip> interface <port>"],
    }),
    "bgp-max-prefix": ("A prefix limit is set per BGP neighbor.", {
        _IOS: ["router bgp <asn>", "    address-family ipv4 unicast", "    neighbor <ip> maximum-prefix <limit> 80 restart 15"],
    }),
    "bgp-inbound-filter": ("Routes accepted from a BGP neighbor are filtered inbound.", {
        _IOS: ["ip prefix-list <PEER>-IN seq 10 permit <prefix>/<len> le <max>", "ip prefix-list <PEER>-IN seq 1000 deny 0.0.0.0/0 le 32",
               "router bgp <asn>", "    address-family ipv4 unicast", "    neighbor <ip> prefix-list <PEER>-IN in",
               "clear ip bgp <ip> soft in"],
    }),
    "passive-interface": ("The routing process is passive by default and active only towards routers.", {
        _IOS: ["router ospf <id>", "    passive-interface default", "    no passive-interface <router-facing-if>"],
    }),
    "source-route": ("Source routing is a global setting.", {_IOS: ["no ip source-route"]}),
    "legacy-services": ("Legacy services are global settings.", {
        _IOS: ["no service tcp-small-servers", "no service udp-small-servers", "no ip finger", "no service pad",
               "no ip bootp server", "no ip identd", "no service config", "no boot network"],
    }),
    "icmp-redirects": ("ICMP redirects are turned off per layer-3 interface.", {
        _IOS: ["interface <name>", "    no ip redirects", "    no ipv6 redirects"],
    }),
    "directed-broadcast": ("Directed broadcast forwarding is turned off per interface.", {
        _IOS: ["interface <name>", "    no ip directed-broadcast"],
    }),
    "proxy-arp-routed": ("Proxy ARP is turned off per layer-3 interface.", {
        _IOS: ["interface <name>", "    no ip proxy-arp", "! IOS-XE, all interfaces at once:", "ip arp proxy disable"],
    }),
    "copp": ("Traffic to the CPU is classified and rate-limited by a control-plane policy.", {
        _IOS: ["class-map match-any COPP-MGMT", "    match access-group name COPP-MGMT-ACL", "policy-map COPP",
               "    class COPP-MGMT", "        police 512000 conform-action transmit exceed-action drop",
               "    class class-default", "        police 256000 conform-action transmit exceed-action drop",
               "control-plane", "    service-policy input COPP", "! NX-OS:", "copp profile strict"],
    }),
    "tcp-keepalives": ("TCP keepalives are global settings.", {
        _IOS: ["service tcp-keepalives-in", "service tcp-keepalives-out"],
    }),
    "enable-secret": ("The privileged password is a global setting.", {
        _IOS: ["enable algorithm-type scrypt secret <new-password>", "no enable password"],
    }),
    "password-encryption": ("Password encryption is a global service setting.", {
        _IOS: ["service password-encryption", "username <name> algorithm-type scrypt secret <password>"],
    }),
    # Existing subjects, extended with the switch/router platforms.
    "routing-auth": (None, {
        _IOS: ["interface <name>", "    ip ospf authentication message-digest", "    ip ospf message-digest-key 1 md5 <key>",
               "router bgp <asn>", "    neighbor <ip> password <key>", "interface <name>",
               "    standby <group> authentication md5 key-string <key>"],
    }),
    "admin-crypto": (None, {_IOS: ["ip ssh version 2", "crypto key generate rsa modulus 3072"]}),
    "aaa-accounting": (None, {
        _IOS: ["aaa accounting commands 15 default start-stop group tacacs+",
               "aaa authorization commands 15 default group tacacs+ local", "aaa authorization config-commands"],
    }),
    "log-identity": (None, {
        _IOS: ["service timestamps log datetime msec localtime show-timezone", "logging origin-id hostname"],
    }),
}


def _add_platform(label: str, commands: dict[str, list[str]]) -> None:
    """Add one platform's commands to the subjects above (and to existing guides)."""
    for subject, lines in commands.items():
        NETWORK_DEVICE_COMMANDS.setdefault(subject, (None, {}))[1][label] = lines


_add_platform("Juniper Junos (EX/MX)", {
    "dhcp-snooping": ["set vlans <V> forwarding-options dhcp-security",
                      "set vlans <V> forwarding-options dhcp-security group TRUSTED overrides trusted interface <uplink>.0"],
    "arp-inspection": ["set vlans <V> forwarding-options dhcp-security arp-inspection"],
    "storm-control": ["set forwarding-options storm-control-profiles SC all bandwidth-percentage 5",
                      "set interfaces <port> unit 0 family ethernet-switching storm-control SC"],
    "vtp": ["delete protocols mvrp", "delete protocols gvrp"],
    "native-vlan": ["delete interfaces <trunk> native-vlan-id", "set interfaces <trunk> native-vlan-id <unused-vlan>"],
    "access-vlan": ["set interfaces <port> unit 0 family ethernet-switching vlan members <vlan>"],
    "trunk-allowed": ["delete interfaces <trunk> unit 0 family ethernet-switching vlan members all",
                      "set interfaces <trunk> unit 0 family ethernet-switching vlan members [ <v1> <v2> ]"],
    "ip-source-guard": ["set vlans <V> forwarding-options dhcp-security ip-source-guard"],
    "bgp-max-prefix": ["set protocols bgp group <G> neighbor <N> family inet unicast prefix-limit maximum <n> teardown 90"],
    "bgp-inbound-filter": ["set policy-options policy-statement <PEER>-IN term OK from route-filter <prefix> orlonger",
                           "set policy-options policy-statement <PEER>-IN term OK then accept",
                           "set policy-options policy-statement <PEER>-IN then reject",
                           "set protocols bgp group <G> import <PEER>-IN"],
    "passive-interface": ["set protocols ospf area <A> interface all passive", "set protocols ospf area <A> interface <transit-if>"],
    "source-route": ["delete chassis source-route"],
    "legacy-services": ["delete system services finger"],
    "icmp-redirects": ["set system no-redirects", "set interfaces <if> unit <u> family inet no-redirects"],
    "directed-broadcast": ["delete interfaces <if> unit <u> family inet targeted-broadcast"],
    "proxy-arp-routed": ["delete interfaces <if> unit <u> proxy-arp"],
    "copp": ["set firewall family inet filter PROTECT-RE term <name> from source-prefix-list <list>",
             "set firewall family inet filter PROTECT-RE term <name> then accept",
             "set firewall family inet filter PROTECT-RE term DEFAULT then discard",
             "set interfaces lo0 unit 0 family inet filter input PROTECT-RE"],
    "enable-secret": ["set system login password format sha512", "set system root-authentication plain-text-password"],
    "routing-auth": ["set protocols ospf area <A> interface <if> authentication md5 1 key <key>",
                     "set protocols bgp group <G> authentication-key <key>",
                     "set interfaces <if> unit <u> family inet address <a> vrrp-group <g> authentication-type md5",
                     "set interfaces <if> unit <u> family inet address <a> vrrp-group <g> authentication-key <key>"],
    "admin-crypto": ["set system services ssh protocol-version v2", "set system services ssh ciphers [ aes256-ctr aes128-ctr ]"],
    "aaa-accounting": ["set system accounting events [ login change-log interactive-commands ]",
                       "set system accounting destination tacplus"],
    "log-identity": ["set system syslog time-format year millisecond"],
    "switchport": ["set protocols rstp interface <port> edge", "set protocols rstp bpdu-block-on-edge",
                   "set protocols rstp interface <uplink> no-root-port", "set switch-options interface <port>.0 interface-mac-limit 5"],
    "snmp": ["set snmp v3 usm local-engine user <u> authentication-sha256 authentication-password <p>",
             "set snmp v3 usm local-engine user <u> privacy-aes128 privacy-password <p>", "delete snmp community <c>"],
    "ntp": ["set system ntp authentication-key 1 type sha256 value <k>", "set system ntp trusted-key 1",
            "set system ntp server <ip> key 1"],
    "banner": ['set system login message "<text>"', 'set system login announcement "<text>"'],
    "admin-session": ["set system login class <C> idle-timeout 10", "set system login user <u> class <C>"],
    "management": ["delete system services telnet", "delete system services web-management http",
                   "set system services ssh protocol-version v2"],
    "aaa": ["set system tacplus-server <ip> secret <s>", "set system authentication-order [ tacplus password ]"],
    "route": ["set routing-options static route <prefix> next-hop <ip>"],
})


_add_platform("Arista EOS", {
    "storm-control": ["interface <EthernetX>", "    storm-control broadcast level 1", "    storm-control multicast level 1"],
    "native-vlan": ["interface <EthernetX>", "    switchport trunk native vlan <unused-id>", "! or tag it:",
                    "    switchport trunk native vlan tag"],
    "access-vlan": ["interface <EthernetX>", "    switchport access vlan <vlan>", "! or, if unused:", "    shutdown"],
    "trunk-allowed": ["interface <EthernetX>", "    switchport trunk allowed vlan <list>"],
    "bgp-max-prefix": ["router bgp <asn>", "    neighbor <peer> maximum-routes <n>", "    neighbor <peer> maximum-accepted-routes <n>"],
    "bgp-inbound-filter": ["router bgp <asn>", "    neighbor <peer> route-map <RM-IN> in",
                           "    bgp missing-policy direction in action deny"],
    "passive-interface": ["router ospf <id>", "    passive-interface default", "    no passive-interface <ifname>"],
    "icmp-redirects": ["no ip icmp redirect"],
    "directed-broadcast": ["interface <name>", "    no ip directed-broadcast"],
    "proxy-arp-routed": ["interface <name>", "    no ip proxy-arp"],
    "copp": ["system control-plane", "    ip access-group <CP-ACL> in"],
    "enable-secret": ["enable password <new-password>  (EOS stores it as sha512)"],
    "routing-auth": ["router bgp <asn>", "    neighbor <peer> password <key>", "interface <name>",
                     "    ip ospf authentication message-digest", "    ip ospf message-digest-key 1 sha256 <key>",
                     "    vrrp <id> peer authentication ietf-md5 key-string <key>"],
    "admin-crypto": ["management ssh", "    cipher aes256-ctr aes192-ctr aes128-ctr", "management security",
                     "    ssl profile <P>", "        tls versions 1.2"],
    "aaa-accounting": ["aaa accounting commands all default start-stop group <TACACS>",
                       "aaa authorization commands all default group <TACACS> local"],
    "management": ["management telnet", "    shutdown", "management api http-commands", "    no protocol http"],
    "switchport": ["spanning-tree edge-port bpduguard default", "spanning-tree guard loop default",
                   "interface <EthernetX>", "    spanning-tree portfast", "    spanning-tree guard root"],
    "snmp": ["snmp-server group NMS v3 priv read ALL", "snmp-server user nms NMS v3 auth sha256 <pw> priv aes <pw>",
             "no snmp-server community public"],
    "ntp": ["ntp authentication-key 1 sha1 <key>", "ntp trusted-key 1", "ntp authenticate", "ntp server vrf MGMT <ip> key 1"],
    "banner": ["banner login", "<text>", "EOF", "banner motd", "<text>", "EOF"],
    "admin-session": ["management ssh", "    idle-timeout 10", "management console", "    idle-timeout 10"],
    "aaa": ["tacacs-server host <ip> vrf MGMT key <key>", "aaa group server tacacs+ TACACS", "    server <ip> vrf MGMT",
            "aaa authentication login default group TACACS local"],
    "route": ["ip route [vrf <V>] <prefix>/<len> <next-hop>"],
})


#: One label covers ArubaOS-Switch (ProCurve) and AOS-CX; each block names
#: which form is which.  AOS-CX BGP maximum-prefix is left out: its syntax
#: could not be confirmed, and a wrong command is worse than none.
_add_platform("Aruba / HPE switch", {
    "dhcp-snooping": ["! ArubaOS-Switch:", "dhcp-snooping", "dhcp-snooping vlan <ids>", "dhcp-snooping trust <uplinks>",
                      "! AOS-CX:", "dhcpv4-snooping", "vlan <id>", "    dhcpv4-snooping", "interface <uplink>",
                      "    dhcpv4-snooping trust"],
    "arp-inspection": ["! ArubaOS-Switch:", "arp-protect", "arp-protect vlan <ids>", "arp-protect trust <uplinks>",
                       "! AOS-CX:", "vlan <id>", "    arp inspection", "interface <uplink>", "    arp inspection trust"],
    "storm-control": ["! ArubaOS-Switch:", "interface <port> broadcast-limit 5", "! AOS-CX:", "interface <port>",
                      "    rate-limit broadcast 1000 kbps", "    rate-limit multicast 1000 kbps"],
    "vtp": ["! ArubaOS-Switch:", "no gvrp", "! AOS-CX:", "no mvrp"],
    "native-vlan": ["! ArubaOS-Switch:", "vlan 1", "    no untagged <trunk>", "! AOS-CX:", "interface <trunk>",
                    "    vlan trunk native <unused-vlan>", "    ! or: vlan trunk native 1 tag"],
    "access-vlan": ["! ArubaOS-Switch:", "vlan <id> untagged <ports>", "interface <unused-port> disable", "! AOS-CX:",
                    "interface <port>", "    vlan access <id>"],
    "trunk-allowed": ["! AOS-CX:", "interface <trunk>", "    no vlan trunk allowed all", "    vlan trunk allowed <ids>"],
    "ip-source-guard": ["! ArubaOS-Switch:", "ip source-lockdown <ports>", "! AOS-CX:", "interface <port>",
                        "    ipv4 source-lockdown"],
    "bgp-inbound-filter": ["! AOS-CX:", "router bgp <asn>", "    address-family ipv4 unicast",
                           "        neighbor <ip> route-map <RM-IN> in"],
    "source-route": ["no ip source-route"],
    "icmp-redirects": ["no ip icmp redirect"],
    "directed-broadcast": ["no ip directed-broadcast"],
    "proxy-arp-routed": ["! ArubaOS-Switch:", "vlan <id>", "    no ip proxy-arp", "! AOS-CX:", "interface <name>",
                         "    no ip proxy-arp"],
    "copp": ["! AOS-CX:", "apply copp-policy default"],
    "enable-secret": ["! ArubaOS-Switch:", "password manager user-name <user> sha256 <password>"],
    "password-encryption": ["! ArubaOS-Switch:", "encrypt-credentials"],
    "routing-auth": ["! ArubaOS-Switch:", "vlan <id>", "    ip ospf <ip> md5-auth-key-chain <chain>",
                     "! AOS-CX:", "interface <name>", "    ip ospf authentication message-digest",
                     "    ip ospf message-digest-key 1 md5 plaintext <key>", "router bgp <asn>",
                     "    neighbor <ip> password plaintext <key>"],
    "aaa-accounting": ["! ArubaOS-Switch:", "aaa accounting commands stop-only tacacs", "aaa authorization commands tacacs",
                       "! AOS-CX:", "aaa accounting all-mgmt default start-stop group <G>",
                       "aaa authorization commands default group <G> local"],
    "admin-crypto": ["! ArubaOS-Switch:", "ip ssh version 2", "no telnet-server", "no web-management plaintext"],
    "management": ["! ArubaOS-Switch:", "no telnet-server", "no web-management plaintext", "web-management ssl",
                   "ip authorized-managers <net> <mask> access manager", "! AOS-CX:",
                   "apply access-list ip MGMT control-plane vrf <vrf>"],
    "switchport": ["! ArubaOS-Switch:", "spanning-tree <ports> admin-edge-port", "spanning-tree <ports> bpdu-protection",
                   "spanning-tree <uplinks> root-guard", "loop-protect <ports>",
                   "port-security <ports> learn-mode static address-limit 1", "! AOS-CX:", "interface <port>",
                   "    spanning-tree port-type admin-edge", "    spanning-tree bpdu-guard", "    spanning-tree root-guard",
                   "    loop-protect"],
    "snmp": ["! ArubaOS-Switch:", "snmpv3 enable", "snmpv3 user <u> auth sha <a> priv aes <p>", "snmpv3 only",
             "no snmp-server community public", "! AOS-CX:",
             "snmpv3 user <u> auth sha auth-pass plaintext <a> priv aes priv-pass plaintext <p>",
             "no snmp-server community public"],
    "ntp": ["ntp authentication-key 1 sha1 plaintext <k> trusted  (AOS-CX; ArubaOS-Switch: ntp authentication key-id 1 ...)",
            "ntp server <ip> key 1"],
    "banner": ["banner motd <delimiter><text><delimiter>", "banner exec <delimiter><text><delimiter>"],
    "admin-session": ["! ArubaOS-Switch:", "console idle-timeout 600", "! AOS-CX:", "session-timeout 10"],
    "aaa": ["! ArubaOS-Switch:", "tacacs-server host <ip> key <k>", "aaa authentication ssh login tacacs local",
            "! AOS-CX:", "tacacs-server host <ip> key plaintext <k> vrf <vrf>", "aaa group server tacacs <G>",
            "    server <ip> vrf <vrf>", "aaa authentication login default group <G> local"],
    "route": ["! ArubaOS-Switch:", "ip route <net> <mask> <gateway>", "! AOS-CX:", "ip route <net>/<len> <gateway> [vrf <vrf>]"],
})


_add_platform("Huawei VRP", {
    "dhcp-snooping": ["dhcp enable", "dhcp snooping enable", "vlan <id>", "    dhcp snooping enable",
                      "interface <uplink>", "    dhcp snooping trusted"],
    "arp-inspection": ["vlan <id>", "    arp anti-attack check user-bind enable"],
    "storm-control": ["interface <port>", "    broadcast-suppression 5", "    multicast-suppression 5", "    unicast-suppression 5"],
    "vtp": ["undo gvrp", "! VCMP, where used:", "vcmp authentication sha2-256 password <pw>", "! or: vcmp role silent"],
    "native-vlan": ["interface <trunk>", "    port trunk pvid vlan <unused-vlan>", "    undo port trunk allow-pass vlan 1"],
    "access-vlan": ["interface <port>", "    port link-type access", "    port default vlan <vlan>"],
    "trunk-allowed": ["interface <trunk>", "    undo port trunk allow-pass vlan all", "    port trunk allow-pass vlan <list>"],
    "ip-source-guard": ["vlan <id>", "    ip source check user-bind enable"],
    "bgp-max-prefix": ["bgp <as>", "    ipv4-family unicast", "        peer <ip> route-limit <n> 80"],
    "bgp-inbound-filter": ["ip ip-prefix <P> index 10 permit <net> <len>", "bgp <as>", "    ipv4-family unicast",
                           "        peer <ip> ip-prefix <P> import"],
    "passive-interface": ["ospf <n>", "    silent-interface all", "    undo silent-interface <if>"],
    "icmp-redirects": ["undo icmp redirect send"],
    "directed-broadcast": ["interface <if>", "    undo ip forward-broadcast"],
    "proxy-arp-routed": ["interface <if>", "    undo arp-proxy enable"],
    "copp": ["cpu-defend policy <P>", "    car packet-type <type> cir <kbps>", "cpu-defend-policy <P> global"],
    "enable-secret": ["undo super password level 15", "super password level 15 irreversible-cipher <pw>"],
    "routing-auth": ["ospf <n>", "    area <a>", "        authentication-mode hmac-sha256 <id> cipher <key>", "bgp <as>",
                     "    peer <ip> password cipher <pw>", "interface <if>", "    vrrp vrid <n> authentication-mode md5 <key>"],
    "log-identity": ["info-center timestamp log date"],
    "admin-crypto": ["undo ssh server compatible-ssh1x enable", "ssh server cipher aes256_ctr aes128_ctr",
                     "ssh server hmac sha2_256", "ssh server key-exchange dh_group16_sha512 dh_group_exchange_sha256"],
    "aaa-accounting": ["aaa", "    recording-scheme <R>", "        recording-mode hwtacacs <T>", "    cmd recording-scheme <R>",
                       "    authorization-scheme <A>", "        authorization-cmd 15 hwtacacs local"],
    "switchport": ["stp bpdu-protection", "interface <port>", "    stp edged-port enable", "    stp root-protection",
                   "    stp loop-protection", "    port-security enable"],
    "snmp": ["snmp-agent sys-info version v3", "snmp-agent mib-view included <V> iso",
             "snmp-agent group v3 <G> privacy read-view <V> acl <acl>", "snmp-agent usm-user v3 <U> group <G>",
             "snmp-agent usm-user v3 <U> authentication-mode sha2-256", "snmp-agent usm-user v3 <U> privacy-mode aes256"],
    "ntp": ["ntp-service authentication enable", "ntp-service authentication-keyid 1 authentication-mode hmac-sha256 cipher <key>",
            "ntp-service reliable authentication-keyid 1", "ntp-service unicast-server <ip> authentication-keyid 1"],
    "banner": ['header login information "<text>"', 'header shell information "<text>"'],
    "admin-session": ["user-interface vty 0 4", "    idle-timeout 10 0", "user-interface con 0", "    idle-timeout 10 0"],
    "management": ["stelnet server enable", "undo telnet server enable", "user-interface vty 0 4", "    protocol inbound ssh",
                   "    acl 2000 inbound", "ssh server acl 2000"],
    "aaa": ["hwtacacs-server template <T>", "    hwtacacs-server authentication <ip>", "    hwtacacs-server shared-key cipher <key>",
            "aaa", "    authentication-scheme <A>", "        authentication-mode hwtacacs local"],
    "route": ["ip route-static <dest> <mask> <interface> <next-hop> description <text>"],
})


def _merge_network_device_commands() -> None:
    for subject, (intro, commands) in NETWORK_DEVICE_COMMANDS.items():
        guide = GUIDES.get(subject)
        if guide is None:
            GUIDES[subject] = RemediationGuide(subject=subject.replace("-", " "), intro=intro or "", commands=dict(commands))
            continue
        for label, lines in commands.items():
            guide.commands.setdefault(label, lines)


_merge_network_device_commands()
