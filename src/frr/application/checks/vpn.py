"""VPN peers and crypto baseline."""

from frr.application.checks.base import DeterministicCheck, _join
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


class VpnMissingPeerCheck(DeterministicCheck):
    id = "FRR-VPN-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for vpn in model.vpn_configuration:
            if vpn.enabled and not vpn.peer:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{vpn.name}",
                        evidence=[Evidence(location=f"vpn.{vpn.name}.peer", detail="No peer extracted")],
                    )
                )
        return findings


class VpnCryptoBaselineCheck(DeterministicCheck):
    """Cryptographic baseline for the VPN configuration.

    A disabled tunnel is deliberately *not* treated the way a disabled rule is.
    A rule's scope is exactly itself, so switching it off provably stops the
    traffic.  A weak proposal is not owned by the tunnel: an IKE proposal set is
    offered by the responder to any peer that negotiates, and SSL-VPN settings
    apply the moment the service is switched on.  The export cannot show whether
    the IKE or SSL-VPN listener is running, so when every extracted tunnel is
    disabled the finding is routed to manual validation under ``FRR-VPN-003``
    rather than reported as an active weakness or dropped.
    """

    id = "FRR-VPN-002"

    #: Reported instead of ``FRR-VPN-002`` when no enabled tunnel was extracted.
    UNSCOPED_ID = "FRR-VPN-003"
    also_emits = ("FRR-VPN-003",)

    #: RFC 8247 s2.4: groups 1, 2 and 5 are MUST NOT; 22, 23 and 24 are
    #: SHOULD NOT. Everything from 14 up is acceptable, and the elliptic
    #: curve groups 19, 20 and 21 are stronger than the MODP ones.
    #:
    #: The gate was `!= "24"`, so a tunnel negotiating group 21 -- a 521-bit
    #: elliptic curve -- was reported as weak, while the only group the check
    #: accepted is one the RFC deprecates.
    _WEAK_DH_GROUPS = frozenset({"1", "2", "5", "22", "23", "24"})

    #: RFC 8247 s2.2: the SHA2 family. The gate was `!= "SHA512"`, so SHA-256
    #: and SHA-384 -- the MUST and SHOULD of that RFC -- were reported weak.
    _APPROVED_HASHES = frozenset({"sha256", "sha384", "sha512", "sha2256", "sha2384", "sha2512"})

    #: AES-256 in the spellings platforms write, with the mode suffix PAN-OS
    #: adds (``aes-256-cbc``, ``aes-256-gcm``).  Matching the bare
    #: ``AES-256`` string reported a PAN-OS XML export using AES-256 as below
    #: the AES-256 baseline.
    _APPROVED_CIPHERS = frozenset({"aes256", "aes512", "aes256cbc", "aes256gcm", "aes256gcm16", "aes256ctr"})

    #: 24 hours. The gate was `!= 28800`, which flagged a *shorter* lifetime
    #: -- a stronger setting -- as readily as a longer one.
    _MAX_PHASE1_LIFETIME = 86400

    @staticmethod
    def _normalise(value: str) -> str:
        return value.lower().replace("-", "").replace("_", "").replace("hmac", "").strip()

    #: The statement that states each weakness. The proof is the first one the
    #: export has, in the order the weaknesses are listed: a finding raised by
    #: a disabled PFS was proved by ``set proposal aes256-sha256``, a line
    #: that is compliant and says nothing about PFS.
    _ANCHORS = {
        "IKE version": ["set ike-version", "crypto ikev1", "crypto isakmp policy"],
        "encryption": ["set proposal", "crypto ikev2 proposal", "crypto isakmp policy", "encryption"],
        "integrity": ["set proposal", "crypto ikev2 proposal", "crypto isakmp policy", "integrity"],
        "DH group": ["set dhgrp", "group"],
        "key lifetime": ["set keylife", "lifetime"],
        "PFS": ["set pfs", "set pfs group"],
        "split tunnelling": ["set split-tunneling", "split-tunnel-policy"],
    }

    def _anchors(self, labels: list[str]) -> list[str]:
        anchors: list[str] = []
        for label in labels:
            for anchor in self._ANCHORS.get(label, []):
                if anchor not in anchors:
                    anchors.append(anchor)
        return anchors

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.vpn_configuration:
            return []
        crypto = model.vpn_crypto
        issues = []
        #: What the title names, so a finding raised only by a disabled PFS
        #: is not titled "weak encryption or integrity algorithm".
        labels: list[str] = []
        if crypto.ike_version and crypto.ike_version.lower() != "ikev2":
            issues.append(f"IKE version is {crypto.ike_version}")
            labels.append("IKE version")
        # AES-256 (and stronger approved suites) is the normal baseline; the
        # previous AES-512-only gate incorrectly flagged standard AES-256.
        if crypto.phase1_encryption and self._normalise(crypto.phase1_encryption) not in self._APPROVED_CIPHERS:
            issues.append(f"phase 1 encryption is {crypto.phase1_encryption}")
            labels.append("encryption")
        if crypto.phase1_hash and self._normalise(crypto.phase1_hash) not in self._APPROVED_HASHES:
            issues.append(f"phase 1 hash is {crypto.phase1_hash}")
            labels.append("integrity")
        group = (crypto.phase1_dh_group or "").strip().lower().replace("group", "").strip()
        if group and group in self._WEAK_DH_GROUPS:
            issues.append(
                f"phase 1 DH group is {crypto.phase1_dh_group}"
                + (" (RFC 8247 lists it as MUST NOT / SHOULD NOT)" if group in {"1", "2", "5", "22", "23", "24"} else "")
            )
            labels.append("DH group")
        if crypto.phase1_lifetime_seconds and crypto.phase1_lifetime_seconds > self._MAX_PHASE1_LIFETIME:
            hours = crypto.phase1_lifetime_seconds / 3600
            issues.append(
                f"phase 1 lifetime is {crypto.phase1_lifetime_seconds} seconds ({hours:.0f} hours)"
            )
            labels.append("key lifetime")
        if crypto.pfs_enabled is False:
            issues.append("PFS is disabled")
            labels.append("PFS")
        if crypto.split_tunnel_enabled is True:
            issues.append("split tunneling is enabled")
            labels.append("split tunnelling")
        if not issues:
            return []
        anchors = self._anchors(labels)
        if any(vpn.enabled for vpn in model.vpn_configuration):
            return [
                self.finding(
                    finding_id=self.id,
                    title_values={"summary": _join(labels)},
                    target_values={
                        "description": (
                            "The IKE proposal this device offers falls below the "
                            f"baseline on {_join(labels)}: {'; '.join(issues)}. The "
                            "responder offers its proposal set to any peer that "
                            "negotiates, so the weakest entry in it is what an "
                            "attacker gets to choose."
                        )
                    },
                    evidence=[
                        Evidence(
                            location="vpn_crypto",
                            detail="; ".join(issues),
                            config_anchor=anchors,
                        )
                    ],
                )
            ]
        dormant = ", ".join(vpn.name for vpn in model.vpn_configuration)
        rule = self.catalog.get(self.UNSCOPED_ID)
        return [
            Finding(
                id=self.UNSCOPED_ID,
                title=rule.title,
                severity=rule.severity,
                description=rule.description,
                evidence=[
                    Evidence(
                        location="vpn_crypto",
                        detail=(
                            f"{'; '.join(issues)}. Every extracted tunnel is disabled ({dormant}), "
                            "but the export cannot show whether the IKE or SSL-VPN listener is running, "
                            "so the proposal set may still be offered to a peer."
                        ),
                        config_anchor=anchors,
                    )
                ],
                requires_manual_validation=True,
                benchmark_basis=rule.benchmarks,
                compliance=rule.compliance,
                references=rule.references,
            )
        ]
