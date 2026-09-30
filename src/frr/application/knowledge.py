from dataclasses import dataclass

from frr.domain.findings import Finding, Reference


@dataclass(frozen=True)
class KnowledgeDocument:
    title: str
    source: str
    url: str | None
    keywords: tuple[str, ...]
    #: Vendor tokens this document is valid for.  Empty means vendor-neutral
    #: (a standard), so it may be cited on any device.  A vendor document cited
    #: on another vendor's device is simply wrong, and a reader who follows the
    #: link finds guidance for hardware they do not own.
    vendors: tuple[str, ...] = ()


class KnowledgeRepository:
    def __init__(self) -> None:
        self._documents = [
            KnowledgeDocument(
                title="PCI DSS firewall configuration requirements",
                source="PCI DSS",
                url="https://www.pcisecuritystandards.org/",
                keywords=("pci", "firewall", "traffic", "rule"),
            ),
            KnowledgeDocument(
                title="NIST audit event guidance",
                source="NIST SP 800-53",
                url="https://csrc.nist.gov/",
                keywords=("logging", "audit", "event"),
            ),
            KnowledgeDocument(
                title="CIS network infrastructure management guidance",
                source="CIS Controls",
                url="https://www.cisecurity.org/controls",
                keywords=("management", "telnet", "http", "secure"),
            ),
            # Was an internal label with no URL, attached to any finding whose
            # text contained "rule" -- 677 rows across the real exports that a
            # reader could not look up.  A reference the client cannot open is
            # not a reference, so this cites the firewall-policy standard the
            # baseline is drawn from.
            KnowledgeDocument(
                title="NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy",
                source="NIST",
                url="https://csrc.nist.gov/pubs/sp/800/41/r1/final",
                keywords=("permissive", "filter", "rule", "route", "console", "password"),
            ),
            KnowledgeDocument(
                title="Fortinet FortiOS administration and firewall policy guidance",
                source="Fortinet",
                url="https://docs.fortinet.com/",
                keywords=("fortinet", "fortios", "vdom", "allowaccess"),
                vendors=("fortinet",),
            ),
            KnowledgeDocument(
                title="Palo Alto PAN-OS security policy and virtual systems guidance",
                source="Palo Alto Networks",
                url="https://docs.paloaltonetworks.com/",
                keywords=("palo", "pan-os", "vsys", "virtual router"),
                vendors=("palo", "pan_os", "panos"),
            ),
            KnowledgeDocument(
                title="NIST NVD software vulnerability reference",
                source="NIST NVD",
                url="https://nvd.nist.gov/",
                # Not "version" or "software": "SSH version 1" and "software
                # switch" matched, and a crypto finding cited the CVE database.
                keywords=("vulnerability", "cve", "firmware"),
            ),
            KnowledgeDocument(
                title="Cisco PSIRT advisory reference",
                source="Cisco PSIRT",
                url="https://sec.cloudapps.cisco.com/security/center/publicationListing.x",
                keywords=("psirt", "advisory"),
                vendors=("cisco",),
            ),
        ]

    def find_references(self, finding: Finding) -> list[Reference]:
        """Standards and vendor guidance that bear on this finding.

        A vendor document is only offered for that vendor's devices.  The
        Fortinet entry used to match on the bare word ``policy``, so every
        Sophos, pfSense, Cisco and PAN-OS finding whose title said "policy"
        cited FortiOS documentation -- 336 references across seven real
        exports, each one pointing the reader at the wrong vendor's manual.
        """
        haystack = f"{finding.title} {finding.description}".lower()
        vendor = f"{finding.device_type or ''} {finding.device_name or ''}".lower()
        references = [
            Reference(title=doc.title, source=doc.source, url=doc.url)
            for doc in self._documents
            if any(keyword in haystack for keyword in doc.keywords)
            and (not doc.vendors or any(token in vendor for token in doc.vendors))
        ]
        return references[:3]
