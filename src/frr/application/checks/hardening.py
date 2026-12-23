"""Vendor hardening items read by parsers/hardening.py."""

from frr.application.checks.base import DeterministicCheck
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


def _hardening_evidence(item, location: str) -> Evidence:
    """Evidence for a hardening setting, quoting the line it was read from."""
    return Evidence(
        location=location,
        detail=item.detail,
        raw_line_number=item.line_number,
        raw_snippet=item.line,
        proof_status="config_statement" if item.line else "absent_from_export",
    )


class _HardeningItemCheck(DeterministicCheck):
    """One finding per hardening item a vendor reader reported."""

    scope = "device"
    #: Attribute of ``HardeningSettings`` holding the items.
    field_name = ""
    location = ""

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        return [
            self.finding(
                finding_id=f"{self.id}:{item.subject}",
                evidence=[_hardening_evidence(item, f"{self.location}.{item.subject}")],
                title_values={"subject": item.label or item.subject},
            )
            for item in getattr(model.hardening, self.field_name)
        ]


class SourceVerificationCheck(_HardeningItemCheck):
    """Internet-facing interface with anti-spoofing (uRPF / src-check) off."""

    id = "FRR-SPOOF-001"
    field_name = "spoofing"
    location = "hardening.spoofing"


class WeakManagementCryptoCheck(_HardeningItemCheck):
    """SSH v1, admin HTTPS below TLS 1.2, FortiOS strong-crypto off."""

    id = "FRR-MGMT-009"
    field_name = "weak_admin_crypto"
    location = "hardening.admin_crypto"


class DosProtectionCheck(_HardeningItemCheck):
    """Internet-facing interface or zone with no flood / DoS protection."""

    id = "FRR-DOS-001"
    field_name = "dos"
    location = "hardening.dos"


class RoutingAuthenticationCheck(_HardeningItemCheck):
    """OSPF or BGP adjacency with no authentication."""

    id = "FRR-ROUTE-004"
    field_name = "routing_auth"
    location = "hardening.routing"


class CommandAccountingCheck(_HardeningItemCheck):
    """TACACS+ in use without command accounting or authorization."""

    id = "FRR-AAA-002"
    field_name = "aaa_accounting"
    location = "hardening.aaa"


class IntrazoneAllowCheck(_HardeningItemCheck):
    """A zone that passes traffic between its members without a policy."""

    id = "FRR-ZONE-001"
    scope = "context"
    field_name = "intrazone"
    location = "zones"


class _VendorItemCheck(_HardeningItemCheck):
    """Tier 2: one finding per item a vendor reader filed under this control's id.

    With ``group_noun`` set, the items are one condition seen in several places
    (four syslog servers, all over UDP): one finding, one evidence row each.
    """

    location = "hardening"
    group_noun = ""

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        items = model.hardening.vendor_items.get(self.id, [])
        if self.group_noun and items:
            subject = items[0].subject if len(items) == 1 else f"{len(items)} {self.group_noun}"
            return [
                self.finding(
                    finding_id=f"{self.id}:{model.context_name or 'device'}",
                    evidence=[_hardening_evidence(item, f"{self.location}.{item.subject}") for item in items],
                    title_values={"subject": subject},
                )
            ]
        return [
            self.finding(
                finding_id=f"{self.id}:{item.subject}",
                evidence=[_hardening_evidence(item, f"{self.location}.{item.subject}")],
                title_values={"subject": item.subject},
            )
            for item in items
        ]


class SslVpnWeakTlsCheck(_VendorItemCheck):
    """FortiGate SSL-VPN accepting TLS 1.0 / 1.1."""

    id = "FRR-VPN-004"


class HaWithoutMonitorCheck(_VendorItemCheck):
    """FortiGate HA cluster that monitors no interface."""

    id = "FRR-RESILIENCE-002"


class UnencryptedLogTransportCheck(_VendorItemCheck):
    """FortiGate syslog over UDP / without TLS, or weak FortiAnalyzer encryption."""

    id = "FRR-LOG-005"
    group_noun = "log destinations"


class UsbAutoInstallCheck(_VendorItemCheck):
    """FortiGate USB auto-install of configuration or firmware."""

    id = "FRR-SERVICE-004"


class PasswordRecoveryCheck(_VendorItemCheck):
    """ASA password recovery left on."""

    id = "FRR-AUTH-011"


class MasterPassphraseCheck(_VendorItemCheck):
    """ASA stored secrets not AES-encrypted under a master passphrase."""

    id = "FRR-AUTH-012"


class DnsGuardDisabledCheck(_VendorItemCheck):
    """ASA DNS guard turned off."""

    id = "FRR-SERVICE-005"


class ProxyArpOnInternetCheck(_VendorItemCheck):
    """ASA proxy ARP left on an internet-facing interface."""

    id = "FRR-INTF-004"


class IcmpToDeviceFromInternetCheck(_VendorItemCheck):
    """ASA answering ICMP on an internet-facing interface."""

    id = "FRR-MGMT-010"


class LogRecordIdentityCheck(_VendorItemCheck):
    """ASA syslog without timestamps or a device identifier."""

    id = "FRR-LOG-006"


class ManagementPermittedIpCheck(_VendorItemCheck):
    """PAN-OS management interface with no permitted IP list."""

    id = "FRR-MGMT-011"


class ContentUpdateScheduleCheck(_VendorItemCheck):
    """PAN-OS without recurring threat / antivirus / WildFire updates."""

    id = "FRR-SERVICE-006"
