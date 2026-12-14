"""Service categories used by the network-flow test cases.

Nipper groups the services a rule exposes into administrative, clear-text,
potentially sensitive and potentially unnecessary -- and, importantly, it
*publishes the list it checked*: every finding states ``ssh (tcp/22)``,
``telnet (tcp/23)``, ``snmp (udp/161)`` and so on before saying what it found.
That list is the definition of the test, and without it a reader cannot tell
whether their own concern was covered or argue with the result.

So each port here carries the service name it belongs to. That name is used
twice: to publish what the test case looked for, and to say what a rule
actually exposes -- ``syslog (udp/514)`` rather than a bare ``tcp/udp/514``,
which tells the reader nothing they did not already have to look up.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PortRange:
    """A port span and the service that owns it."""

    name: str
    low: int
    high: int
    protocol: str = "tcp"

    def __post_init__(self) -> None:
        if self.high < self.low:
            raise ValueError(f"{self.name}: {self.low}-{self.high} is inverted")

    def contains(self, port: int) -> bool:
        return self.low <= port <= self.high

    def overlaps(self, low: int, high: int) -> bool:
        return low <= self.high and high >= self.low

    @property
    def label(self) -> str:
        span = str(self.low) if self.low == self.high else f"{self.low}-{self.high}"
        return f"{self.name} ({self.protocol}/{span})"


@dataclass(frozen=True)
class ServiceCategory:
    key: str
    label: str
    ports: tuple[PortRange, ...]
    #: Service names matched directly, for a rule whose service object the
    #: export did not define. Kept separate from ``ports`` because there is no
    #: port to state alongside them.
    names: frozenset[str] = field(default_factory=frozenset)
    #: Word tokens that turn a matched name into its encrypted variant.  Sophos
    #: ships ``SMTP(S)`` (SMTPS, tcp/465) and exports name only the service, so
    #: its tokens ``{smtp, s}`` matched clear-text SMTP; one real SFOS export
    #: raised ``SMTP(S)`` and ``SMTP_SECURE`` as clear text on 6 mail rules.
    #: A name match carrying one of these is not taken as the clear protocol.
    secure_markers: frozenset[str] = field(default_factory=frozenset)
    note: str = ""

    @property
    def definition(self) -> list[str]:
        """What this test case looked for, as the report should state it."""
        return [item.label for item in self.ports]

    def matching(self, port_low: int, port_high: int) -> list[PortRange]:
        return [item for item in self.ports if item.overlaps(port_low, port_high)]


ADMINISTRATIVE = ServiceCategory(
    key="administrative",
    label="administrative services",
    ports=(
        PortRange("ssh", 22, 22),
        PortRange("telnet", 23, 23),
        PortRange("tacacs", 49, 49),
        PortRange("tftp", 69, 69, "udp"),
        PortRange("snmp", 161, 161, "udp"),
        PortRange("snmptrap", 162, 162, "udp"),
        PortRange("rexec", 512, 512),
        PortRange("rlogin", 513, 513),
        PortRange("syslog-tcp/rsh", 514, 514),
        PortRange("ipmi", 623, 623, "udp"),
        PortRange("netconf", 830, 830),
        PortRange("ms-wbt-server", 3389, 3389),
        PortRange("rfb", 5900, 5906),
        PortRange("winrm", 5985, 5986),
    ),
    names=frozenset(
        {
            "ssh", "telnet", "rlogin", "rsh", "rexec", "rdp", "ms-rdp", "mstsc",
            "vnc", "x11", "winrm", "netconf", "snmp", "snmptrap", "tftp",
            "ipmi", "tacacs", "console", "ilo", "idrac", "drac",
        }
    ),
    note=(
        "Remote-administration protocols. Nipper's equivalent list also carries plain HTTP/HTTPS "
        "and X11 on tcp/6000-6063; both are excluded from the port list here because on a perimeter "
        "rulebase they are ordinary application traffic \u2014 X11's range alone selected 39 "
        "card-processing rules on a 1,434-rule reference export. X11 is still matched by service name."
    ),
)

CLEAR_TEXT = ServiceCategory(
    key="clear_text",
    label="clear-text services",
    ports=(
        PortRange("ftp-data", 20, 20),
        PortRange("ftp", 21, 21),
        PortRange("telnet", 23, 23),
        PortRange("smtp", 25, 25),
        PortRange("tftp", 69, 69, "udp"),
        PortRange("finger", 79, 79),
        PortRange("http", 80, 80),
        PortRange("pop3", 110, 110),
        PortRange("imap", 143, 143),
        PortRange("snmp", 161, 162, "udp"),
        PortRange("ldap", 389, 389),
        # CLDAP: Active Directory's connectionless LDAP, clear text over UDP.
        PortRange("cldap", 389, 389, "udp"),
        PortRange("rexec", 512, 512),
        PortRange("rlogin", 513, 513),
        # tcp/514 is rsh by assignment and syslog-over-TCP in practice (most
        # `TCP-UDP-514` objects are syslog); the label says both rather than
        # guessing.
        PortRange("syslog-tcp/rsh", 514, 514),
        PortRange("syslog", 514, 514, "udp"),
        PortRange("rsync", 873, 873),
        PortRange("rfb", 5900, 5906),
    ),
    names=frozenset(
        {
            "ftp", "ftps-data", "ftp-data", "telnet", "smtp", "tftp", "finger",
            "http", "web-browsing", "pop3", "imap", "snmp", "ldap", "rlogin",
            "rsh", "rexec", "syslog", "rsync", "vnc", "x11",
        }
    ),
    secure_markers=frozenset({"s", "secure", "ssl", "tls", "starttls", "encrypted"}),
    note="Protocols that carry credentials or payload without transport encryption.",
)

SENSITIVE = ServiceCategory(
    key="sensitive",
    label="potentially sensitive services",
    ports=(
        PortRange("kerberos", 88, 88),
        PortRange("msrpc", 135, 135),
        PortRange("netbios", 137, 139),
        PortRange("ldap", 389, 389),
        PortRange("kerberos-pwd", 464, 464),
        PortRange("microsoft-ds", 445, 445),
        PortRange("ldaps", 636, 636),
        PortRange("rsync", 873, 873),
        PortRange("ms-sql", 1433, 1434),
        PortRange("oracle", 1521, 1526),
        PortRange("oracle-em", 1630, 1630),
        PortRange("radius", 1812, 1813, "udp"),
        PortRange("nfs", 2049, 2049),
        PortRange("docker", 2375, 2376),
        PortRange("mysql", 3306, 3306),
        PortRange("postgresql", 5432, 5432),
        PortRange("redis", 6379, 6379),
        PortRange("kubernetes-api", 6443, 6443),
        PortRange("elasticsearch", 9200, 9200),
        PortRange("memcached", 11211, 11211),
        PortRange("mongodb", 27017, 27019),
        PortRange("db2", 50000, 50000),
    ),
    names=frozenset(
        {
            "kerberos", "microsoft-ds", "smb", "samba", "netbios", "netbios-ns",
            "netbios-ssn", "cifs", "nfs", "ldap", "ldaps", "msrpc", "dce-rpc",
            "mssql", "ms-sql", "sqlnet", "sqlnet1", "sql", "oracle", "mysql",
            "postgres", "postgresql", "mongodb", "mongo", "redis", "db2",
            "elasticsearch", "memcached", "docker", "kubernetes", "radius",
            "rsync",
        }
    ),
    note="Data, authentication and file-sharing services that should not cross a trust boundary unrestricted.",
)

UNNECESSARY = ServiceCategory(
    key="unnecessary",
    label="potentially unnecessary services",
    ports=(
        PortRange("echo", 7, 7),
        PortRange("discard", 9, 9),
        PortRange("systat", 11, 11),
        PortRange("daytime", 13, 13),
        PortRange("netstat", 15, 15),
        PortRange("qotd", 17, 17),
        PortRange("chargen", 19, 19),
        PortRange("time", 37, 37),
        PortRange("whois", 43, 43),
        PortRange("finger", 79, 79),
        PortRange("sunrpc", 111, 111),
        PortRange("ident", 113, 113),
        PortRange("talk", 517, 518, "udp"),
        PortRange("uucp", 540, 540),
    ),
    names=frozenset(
        {
            "echo", "discard", "systat", "daytime", "netstat", "qotd", "chargen",
            "time", "whois", "finger", "sunrpc", "portmap", "ident", "auth",
            "talk", "ntalk", "uucp",
        }
    ),
    note="Legacy diagnostic and information services that provide little function and assist reconnaissance.",
)


#: Narrower categories used by the per-rule service controls, which report a
#: single protocol family rather than a whole class.
REMOTE_DESKTOP = ServiceCategory(
    key="remote_desktop",
    label="remote desktop services",
    ports=(
        PortRange("ms-wbt-server", 3389, 3389),
        PortRange("rfb", 5900, 5906),
    ),
    names=frozenset({"rdp", "ms-rdp", "ms-wbt-server", "mstsc", "vnc", "rfb"}),
    note="Interactive desktop access, which carries an authenticated session across the boundary.",
)

DATABASE = ServiceCategory(
    key="database",
    label="database services",
    ports=(
        PortRange("ms-sql", 1433, 1434),
        PortRange("oracle", 1521, 1526),
        PortRange("oracle-em", 1630, 1630),
        PortRange("mysql", 3306, 3306),
        PortRange("postgresql", 5432, 5432),
        PortRange("redis", 6379, 6379),
        PortRange("elasticsearch", 9200, 9200),
        PortRange("memcached", 11211, 11211),
        PortRange("mongodb", 27017, 27019),
        PortRange("db2", 50000, 50000),
    ),
    names=frozenset(
        {
            "mssql", "ms-sql", "sqlnet", "sqlnet1", "sql", "oracle", "mysql",
            "postgres", "postgresql", "mongodb", "mongo", "redis", "db2",
            "elasticsearch", "memcached",
        }
    ),
    note="Data services that should be reached through an application tier, not directly across a boundary.",
)

CATEGORIES = (ADMINISTRATIVE, CLEAR_TEXT, SENSITIVE, UNNECESSARY)
