"""Runs the deterministic checks over a model.

The checks themselves live in ``frr.application.checks``, one module per family,
and register themselves by declaring an ``id``. The names below are re-exported
so existing imports from this module keep working.
"""

from frr.application.checks import all_check_classes, device_scope_control_ids  # noqa: F401
from frr.application.checks.authentication import (  # noqa: F401
    AaaConfigurationCheck,
    AccountLockoutCheck,
    MinimumPasswordLengthCheck,
    PasswordComplexityCheck,
    PasswordExpiryWarningCheck,
    PasswordHistoryCheck,
    PasswordlessAccountCheck,
    PredictableAdminAccountCheck,
    WeakPasswordAgeCheck,
    WeakPasswordHashCheck,
    WeakPasswordPolicyCheck,
    _PasswordPolicyCheck,
)
from frr.application.checks.base import (  # noqa: F401
    _ANY_ADDRESS,
    _SERVICE_STATEMENTS,
    DeterministicCheck,
    _is_any_address,
    _join,
    describe_policy,
    is_layer2_port,
    service_statements,
    service_value_anchors,
)
from frr.application.checks.hardening import (  # noqa: F401
    CommandAccountingCheck,
    DosProtectionCheck,
    IntrazoneAllowCheck,
    RoutingAuthenticationCheck,
    SourceVerificationCheck,
    WeakManagementCryptoCheck,
    _hardening_evidence,
    _HardeningItemCheck,
)
from frr.application.checks.inspection import (  # noqa: F401
    _PORT_NAMES,
    CertificateOnlyInspectionCheck,
    InternetRuleWithoutIpsCheck,
    UndocumentedRuleCheck,
    UninspectedFileTransferCheck,
    _InspectionPostureCheck,
)
from frr.application.checks.management import (  # noqa: F401
    AdminAccessFromSubnetCheck,
    AdminAccessFromUntrustedZoneCheck,
    AdminLineWithoutTimeoutCheck,
    AdminSessionLogoutDisabledCheck,
    BannerNotConfirmedCheck,
    CertificateExpiryNotExtractedCheck,
    HostnameNotConfiguredCheck,
    IncompleteExportScopeCheck,
    InsecureManagementServiceCheck,
    InterfaceCleartextManagementCheck,
    LongAdminTimeoutCheck,
    ManagementAccessRestrictionCheck,
    MissingHighAvailabilityCheck,
    MissingSecureManagementCheck,
    NameResolutionEnabledCheck,
    NoAdminTimeoutCheck,
    NtpConfigurationCheck,
    PlatformDefaultServiceCheck,
    PostLoginBannerDisabledCheck,
    UnauthenticatedTimeSourceCheck,
)
from frr.application.checks.network import (  # noqa: F401
    AccessPortSecurityCheck,
    BpduFilterCancelsGuardCheck,
    BpduGuardNotEnabledCheck,
    BroadInterVlanAccessCheck,
    DefaultRouteReviewCheck,
    EnabledInterfaceWithoutZoneCheck,
    InterfaceMissingIpCheck,
    LoopGuardNotEnabledCheck,
    OspfLsaLimitCheck,
    PortFastWithoutBpduGuardCheck,
    RootGuardNotEnabledCheck,
    RouteMissingInterfaceCheck,
    TrunkNegotiationCheck,
    UnconfiguredInterfaceCheck,
    VlanBindingGapCheck,
    VlanManagementExposureCheck,
)
from frr.application.checks.objects import (  # noqa: F401
    BroadServiceObjectCheck,
    UndefinedAddressReferenceCheck,
    UnusedAddressObjectCheck,
    _ObjectReferenceCheck,
)
from frr.application.checks.procedural import (  # noqa: F401
    EmergencyAccountCheck,
    FirmwareIntegrityCheck,
    RulebaseReviewEvidenceCheck,
    SegmentationTestCheck,
    SshHostKeyCheck,
)
from frr.application.checks.rule_logging import (  # noqa: F401
    _LOGGING_EVIDENCE_LIMIT,
    DenyRuleMissingLoggingCheck,
    GlobalLoggingNotConfirmedCheck,
    MissingRuleLoggingCheck,
    SuppressedTrafficLoggingCheck,
    WeakSyslogSeverityCheck,
    _RuleLoggingCheck,
)
from frr.application.checks.rule_scope import (  # noqa: F401
    AdministrativeAccessPolicyCheck,
    AnyIpAllowCheck,
    AnyProtocolAllowCheck,
    BroadDestinationAllowCheck,
    BroadDestinationNetworkCheck,
    BroadServiceAllowCheck,
    BroadSourceAllowCheck,
    BroadSourceNetworkCheck,
    CleartextServicePolicyCheck,
    DatabaseServicePolicyReviewCheck,
    RdpPolicyReviewCheck,
    WidePortRangeCheck,
    _ServiceCategoryPolicyCheck,
)
from frr.application.checks.rulebase import (  # noqa: F401
    AnyAnyAllowCheck,
    DisabledPolicyCleanupCheck,
    DisabledRuleLatentRiskCheck,
    DuplicateSecurityPolicyCheck,
    ExpiredScheduleRuleCheck,
    MissingDenyAllTerminatorCheck,
    NatPolicyReviewCheck,
    NoFilteringRulesCheck,
    ShadowedSecurityPolicyCheck,
    SourcePortTrustCheck,
    SpoofableInboundRuleCheck,
    _is_private_or_reserved,
)
from frr.application.checks.snmp import (  # noqa: F401
    DefaultSnmpCommunityCheck,
    SnmpFileTransferUnrestrictedCheck,
    SnmpV3RestrictionCheck,
    SnmpV3WithoutPrivacyCheck,
    WeakSnmpManagementCheck,
)
from frr.application.checks.vpn import (  # noqa: F401
    VpnCryptoBaselineCheck,
    VpnMissingPeerCheck,
)
from frr.application.rule_catalog import RuleCatalog
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Finding


class ReviewEngine:
    def __init__(
        self,
        checks: list[DeterministicCheck] | None = None,
        catalog: RuleCatalog | None = None,
    ) -> None:
        self.catalog = catalog or RuleCatalog.load()
        self.checks = checks or [check(self.catalog) for check in all_check_classes()]

    def analyze(
        self,
        model: CommonFirewallModel,
        raw_model: CommonFirewallModel | None = None,
        device_scope: bool | None = None,
    ) -> list[Finding]:
        """Run every check this model is in scope for.

        ``device_scope`` says whether this context is the one that answers for
        the appliance -- its SNMP, its NTP, its login banner.  Deciding it here
        from ``is_virtual`` alone is only right where a non-virtual context
        exists: a FortiGate export carries the chassis alongside its VDOMs, but
        a PAN-OS export carries only ``vsys1``, which is virtual, so every
        device-wide control was skipped and the device was never checked at
        all.  The caller knows which contexts it holds; this does not.
        """
        findings: list[Finding] = []
        if device_scope is None:
            device_scope = not model.is_virtual
        for check in self.checks:
            if check.scope == "device" and not device_scope:
                continue
            target = raw_model if check.model_form == "raw" and raw_model is not None else model
            findings.extend(check.run(target))
        return self._remove_overlapping_policy_findings(findings)

    def _remove_overlapping_policy_findings(self, findings: list[Finding]) -> list[Finding]:
        """Keep the most specific result when policy checks describe the same condition.

        An any-source/any-destination/any-service allow rule is already represented by
        FRR-POLICY-001. Reporting FRR-POLICY-006, 007, and 008 for that same rule adds
        three lower-severity copies without giving the assessor any new remediation.
        The component checks remain applicable to rules that are broad in only one or
        two dimensions.

        FRR-POLICY-016 does the same for the rule that is unrestricted on both
        address dimensions but names a service: it states the condition once, in
        place of one broad-source and one broad-destination finding.
        """
        subsuming = {
            "FRR-POLICY-001:": ("FRR-POLICY-006:", "FRR-POLICY-007:", "FRR-POLICY-008:"),
            "FRR-POLICY-016:": ("FRR-POLICY-006:", "FRR-POLICY-007:"),
        }
        superseded: set[str] = set()
        for source, targets in subsuming.items():
            policy_ids = {
                finding.id.removeprefix(source)
                for finding in findings
                if finding.id.startswith(source)
            }
            superseded.update(f"{target}{policy_id}" for target in targets for policy_id in policy_ids)
        return [finding for finding in findings if finding.id not in superseded]
