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
