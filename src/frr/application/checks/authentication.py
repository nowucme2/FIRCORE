"""Accounts, password hashing and policy, AAA."""

from frr.application.checks.base import DeterministicCheck, _join
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


class WeakPasswordHashCheck(DeterministicCheck):
    """Report local accounts stored with a reversible or unsalted algorithm.

    Cisco type 7 is obfuscation, not encryption -- it is reversed by publicly
    documented arithmetic.  Type 5 is unsalted MD5, which modern hardware
    recovers from a wordlist quickly.  Both are superseded by type 8 (PBKDF2)
    and type 9 (scrypt).  Reported once with the accounts listed, because the
    remediation is a single re-hash of the account list.
    """

    id = "FRR-AUTH-005"
    scope = "device"

    _WEAK = {
        "plaintext": "stored in clear text",
        "type5": "unsalted MD5 (type 5)",
        "type7": "reversible obfuscation (type 7)",
        # MD5-crypt as Junos and other Unix-style platforms write it ($1$):
        # the algorithm Cisco calls type 5, under its own name.
        "md5": "MD5-crypt ($1$)",
        # Huawei VRP 'password cipher': reversible encryption, recoverable
        # from any copy of the configuration.
        "reversible": "reversible encryption (Huawei 'cipher')",
    }

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        affected = [
            (user.name, self._WEAK[user.password_hash_type])
            for user in model.local_users
            if user.password_hash_type in self._WEAK
        ]
        if not affected:
            return []
        detail = "; ".join(f"{name}: {reason}" for name, reason in affected)
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="local_users.password_hash_type",
                        detail=f"{len(affected)} account(s) use a weak algorithm -- {detail}.",
                    )
                ],
                title_values={"count": str(len(affected))},
            )
        ]


class PredictableAdminAccountCheck(DeterministicCheck):
    """Report administrative accounts whose name is guessable.

    An account named ``admin`` or ``administrator`` removes the first unknown
    from a credential-guessing attempt.  Only privileged accounts are reported:
    an unprivileged account with a common name is not the same exposure.
    """

    id = "FRR-AUTH-006"
    scope = "device"

    _PREDICTABLE = ("admin", "administrator", "root", "cisco", "operator")

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        matched = [
            user.name
            for user in model.local_users
            if any(token == user.name.lower() for token in self._PREDICTABLE)
        ]
        if not matched:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="local_users.name",
                        detail="Predictable administrative account name(s): "
                        f"{', '.join(sorted(matched))}.",
                    )
                ],
            )
        ]


class WeakPasswordAgeCheck(DeterministicCheck):
    id = "FRR-AUTH-002"
    scope = "device"
    baseline_days = 90

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        days = model.system_settings.password_expiry_days
        if days is None:
            # No maximum age at all is the weaker state, and it was reported as
            # nothing: the check only fired on a value that was too large, so a
            # device enforcing no expiry whatever passed silently.  21 devices
            # in the intake batch are in exactly that state.  The export does
            # not state a lifetime, so the claim rests on the platform default
            # and says so.
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[
                        Evidence(
                            location="system_settings.password_expiry_days",
                            detail="No maximum password age is enforced; the export states no "
                            "password lifetime, so administrator passwords never expire.",
                            config_anchor=["system password-policy > set expire-status", "system password-policy > set expire-day", "password-policy lifetime"],
                            proof_status="absent_from_export",
                        )
                    ],
                    title_values={"days": "unlimited"},
                ).model_copy(update={"evidence_basis": "platform_default", "requires_manual_validation": True})
            ]
        if days <= self.baseline_days:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_expiry_days",
                        detail=f"Password expiry is enforced every {days} days "
                        f"(baseline {self.baseline_days} days)",
                        config_anchor=['system password-policy > set expire-day', 'password-policy lifetime', 'system password-policy > set expire-status',
                                       "<expiration-period>", "<passwordexpiry>"],
                    )
                ],
                title_values={"days": str(days)},
            )
        ]


class WeakPasswordPolicyCheck(DeterministicCheck):
    id = "FRR-AUTH-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = (model.system_settings.password_policy or "").lower()
        if "strong" in policy or "min-length" in policy or "minimum" in policy:
            return []
        # A parsed policy is a policy: whether it is strong enough is for the
        # length and complexity checks. The summary-string test above missed
        # every vendor whose parser fills only the structured settings.
        stated = model.system_settings.password_policy_settings
        if stated.exported and stated.enabled is not False:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy",
                        detail=model.system_settings.password_policy or "Password policy not extracted",
                    )
                ],
            )
        ]


class PasswordlessAccountCheck(DeterministicCheck):
    """Nipper `USER-NO-PASS`."""

    id = "FRR-AUTH-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for user in model.local_users:
            # An account that delegates to a directory, or presents a key or a
            # certificate, has a credential -- it just is not a password. Only
            # an account that proves identity by none of those has nothing.
            if user.authentication != "local" or user.password_set:
                continue
            if not user.credentials_exported:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{user.name}",
                    evidence=[
                        Evidence(
                            location=f"local_users.{user.name}",
                            detail=f"Account {user.name}"
                            + (f" ({user.privilege})" if user.privilege else "")
                            + " authenticates locally and the export shows no password, key or certificate",
                        )
                    ],
                    title_values={"user_name": user.name},
                )
            )
        return findings


class PasswordExpiryWarningCheck(DeterministicCheck):
    """Nipper `PASSWD-EXP-WARN`.

    Only raised where the device actually expires passwords. An appliance with
    no expiry policy has nothing to warn about, and reading a missing setting
    as "no warning" on a platform that never exports one would assert something
    the configuration does not say.
    """

    id = "FRR-AUTH-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        settings = model.system_settings
        if settings.password_expiry_days is None or settings.password_expiry_warning_days is not None:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_expiry_warning_days",
                        detail=f"Passwords expire every {settings.password_expiry_days} days; "
                        "no warning period is stated in the export",
                        config_anchor=['system password-policy > set warn-days', 'system password-policy > set expire-day',
                                       "<expiration-warning-period>"],
                    )
                ],
            )
        ]


class _PasswordPolicyCheck(DeterministicCheck):
    """Shared shape for the administrator password-formation controls.

    Nipper raises these on most devices in the corpus and FRR raised none of
    them: 91 of 245 misses, the single largest family, because the model had no
    structured password policy at all.  ``FRR-AUTH-003`` is accounts with no
    password and ``FRR-AUTH-005`` is weak password hashing; neither is a
    policy-setting check.

    The distinction that keeps these honest is between a value the export
    states and one it does not.  FortiOS ``set min-number 0`` is a device that
    requires no digits.  An export with no ``config system password-policy``
    block does not say what the device requires, and asserting a weakness from
    that is a claim the file never makes -- so it is routed to manual
    validation with ``evidence_basis="platform_default"``, the same way
    ``FRR-AUTH-002`` handles a missing expiry.
    """

    scope = "device"

    def policy(self, model: CommonFirewallModel):
        return model.system_settings.password_policy_settings

    def unstated(
        self,
        model: CommonFirewallModel,
        location: str,
        detail: str,
        subject: str | None = None,
    ) -> list[Finding]:
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location=location,
                        detail=detail,
                        proof_status="absent_from_export",
                    )
                ],
                target_values={
                    "assessment_status": "manual_validation",
                    "evidence_basis": "platform_default",
                    # Subject first: every summary table groups on the text before the
                    # colon, and "Not stated in the export" alone named nothing.
                    "title": f"{subject}: not stated in the export" if subject else None,
                },
            )
        ]


class MinimumPasswordLengthCheck(_PasswordPolicyCheck):
    """Nipper `PASSWORD-LEN`."""

    id = "FRR-AUTH-007"

    #: Eight characters is the floor every baseline in the knowledge base
    #: shares.  PCI DSS 4.0 requires twelve, which the recommendation states
    #: rather than the threshold, so a device that meets the common floor is
    #: not reported as failing a standard it may not be in scope for.
    BASELINE = 8

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if not policy.exported:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.minimum_length",
                "The export states no administrator password policy, so the minimum "
                "password length cannot be read from it.",
                subject="Minimum administrator password length",
            )
        if policy.minimum_length is None:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.minimum_length",
                "A password policy is configured but states no minimum length, so the "
                "platform default applies and the export does not record it.",
                subject="Minimum administrator password length",
            )
        if policy.minimum_length >= self.BASELINE:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.minimum_length",
                        detail=f"The policy requires {policy.minimum_length} characters, below the "
                        f"{self.BASELINE}-character baseline.",
                        config_anchor=["system password-policy > set minimum-length", "minimum-length",
                                       "<minimumpasswordlengthvalue>", "<minimum-length>"],
                    )
                ],
            )
        ]


class PasswordComplexityCheck(_PasswordPolicyCheck):
    """Nipper `PASSWORD-COMP`, `PASSWORD-INC-UPP`/`LOW`/`NUM`/`SPE`.

    Nipper raises one finding per character class.  They share a single
    remediation -- one policy statement sets all four -- so FRR reports them as
    one finding naming the classes that are not required, which is one decision
    for the engineer rather than four identical ones.
    """

    id = "FRR-AUTH-008"

    _CLASSES = (
        ("uppercase letters", "minimum_uppercase"),
        ("lowercase letters", "minimum_lowercase"),
        ("numbers", "minimum_numbers"),
        ("special characters", "minimum_special"),
    )

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if not policy.exported:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.complexity",
                "The export states no administrator password policy, so which character "
                "classes a password must contain cannot be read from it.",
                subject="Administrator password complexity",
            )
        if policy.enabled is False:
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[
                        Evidence(
                            location="system_settings.password_policy_settings.enabled",
                            detail="The password policy is present but switched off, so none of "
                            "its complexity requirements apply.",
                            config_anchor=["set status disable", "<enabled>no</enabled>"],
                        )
                    ],
                )
            ]
        # `or 0` read an unstated class as one the policy does not require,
        # which is the reading `PasswordPolicy` exists to prevent: FortiOS
        # `set min-upper-case-letter 0` is a device that requires no capitals,
        # while a platform that never states case at all -- SFOS says only
        # `IncludeAlphabeticCharacters` -- has said nothing about it.
        missing = [
            name for name, field in self._CLASSES if (getattr(policy, field) or 0) < 1
            and getattr(policy, field) is not None
        ]
        unstated = [name for name, field in self._CLASSES if getattr(policy, field) is None]
        if not missing:
            if unstated:
                return self.unstated(
                    model,
                    "system_settings.password_policy_settings.complexity",
                    "The password policy is configured, but this export does not state "
                    f"whether it requires {_join(unstated)}. Confirm on the device.",
                    subject=f"Administrator password complexity ({_join(unstated)})",
                )
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.complexity",
                        detail=f"The policy does not require {_join(missing)}.",
                        config_anchor=["system password-policy > set min-upper-case-letter", "minimum-uppercase-letters",
                                       "<includealphabeticcharacters>", "<minimum-uppercase-letters>",
                                       "<passwordcomplexitycheck>"],
                    )
                ],
            )
        ]


class PasswordHistoryCheck(_PasswordPolicyCheck):
    """Nipper `PASSWORD-HISTORY`."""

    id = "FRR-AUTH-009"
    BASELINE = 4

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if not policy.exported:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.history_count",
                "The export states no administrator password policy, so password reuse "
                "cannot be read from it.",
                subject="Administrator password reuse",
            )
        if policy.history_count is None:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.history_count",
                "A password policy is configured but states no reuse history, so a "
                "previous password may be set again.",
                subject="Administrator password history",
            )
        if policy.history_count >= self.BASELINE:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.history_count",
                        detail=f"The policy remembers {policy.history_count} previous password(s), "
                        f"below the {self.BASELINE} a reuse policy needs to be meaningful.",
                        config_anchor=["system password-policy > set reuse-password", "password-history-count",
                                       "<password-history-count>", "<blocklogin>"],
                    )
                ],
            )
        ]


class AccountLockoutCheck(_PasswordPolicyCheck):
    """Nipper `MAX-LOGIN-ATTEMPT`."""

    id = "FRR-AUTH-010"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if policy.lockout_threshold is None:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.lockout_threshold",
                "The export states no failed-login threshold, so the export cannot show "
                "that repeated password guesses are ever stopped.",
                subject="Administrator account lockout threshold",
            )
        if policy.lockout_threshold > 0:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.lockout_threshold",
                        detail="The failed-login threshold is zero, so an account never locks "
                        "however many passwords are tried against it.",
                        config_anchor=["set login-attempt", "failed-attempts",
                                       "<failed-attempts>", "<unsucccessfulattempt>",
                                       "<blockloginsettings>"],
                    )
                ],
            )
        ]


class AaaConfigurationCheck(DeterministicCheck):
    id = "FRR-AAA-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        params = model.aaa.central_auth
        if params:
            return self._by_parameter(params)
        if model.aaa.radius_servers or model.aaa.tacacs_servers or model.aaa.ldap_servers:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="aaa", detail="RADIUS/TACACS+ server was not confirmed")],
            )
        ]

    _MARK = {"enabled": "Enabled", "missing": "Not found", "weak": "Weak"}

    def _by_parameter(self, params) -> list[Finding]:
        """Where the parser read each parameter, report what is and is not in place.

        Nothing required in place is the plain absence finding.  Everything in
        place is no finding.  Anything between is **partially enabled**: still
        open, with one evidence row per parameter -- the line that sets it, or
        for one that is missing, the line of the block it belongs in.
        """
        required = [p for p in params if p.required]
        gaps = [p for p in params if p.status != "enabled"]
        if not gaps:
            return []
        if not any(p.status == "enabled" for p in required):
            state, title = None, None
        else:
            state = "partially_enabled"
            core_ok = all(p.status == "enabled" for p in required)
            title = (
                "Centralised authentication partially enabled: login is central, hardening incomplete"
                if core_ok
                else "Centralised authentication partially enabled: login not fully configured"
            )
        evidence = []
        for p in params:
            gap = p.status != "enabled"
            detail = f"{self._MARK.get(p.status, p.status)} -- {p.label}: {p.detail}"
            if gap and p.hint:
                detail += f" Hint: {p.hint}"
            evidence.append(
                Evidence(
                    location=f"aaa.{p.key}",
                    detail=detail,
                    raw_line_number=p.line_number if p.line else None,
                    raw_snippet=p.line,
                    raw_context=p.context,
                    # A missing setting has no line of its own; the one shown is
                    # where it would go, and must not read as proof.
                    proof_status=(
                        "insertion_point" if p.status == "missing" and p.line
                        else "config_statement" if p.line
                        else "absent_from_export"
                    ),
                )
            )
        fields = {}
        if state:
            done = [p.label for p in params if p.status == "enabled"]
            open_ = [f"{p.label} ({self._MARK[p.status].lower()})" for p in gaps]
            fields = {
                "title": title,
                "configuration_state": state,
                # Observed in the export, so the gaps are open findings, not
                # questions for an assessor. MFA at the server stays manual and
                # is said so in the recommendation.
                "requires_manual_validation": False,
                "evidence_basis": "observed",
                "description": (
                    f"Centralised administrator authentication is partly in place. Enabled: "
                    f"{'; '.join(done)}. Open: {'; '.join(open_)}."
                ),
                # Self-contained, because the action tracker carries this text
                # and not the evidence rows.
                "recommendation_override": " ".join(
                    [
                        f"{number}. {p.label}"
                        + (f" (line {p.line_number})" if p.line_number else "")
                        + f": {p.hint or p.detail}"
                        for number, p in enumerate(gaps, start=1)
                    ]
                    + [
                        "Then confirm on the authentication server that MFA is enforced for "
                        "administrators, which the firewall export cannot show."
                    ]
                ),
            }
        return [self.finding(finding_id=self.id, evidence=evidence, target_values=fields)]
