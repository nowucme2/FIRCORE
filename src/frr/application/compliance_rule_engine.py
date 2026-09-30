import json
from collections import defaultdict
from dataclasses import dataclass
from dataclasses import fields
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any


DEFAULT_KNOWLEDGE_BASE = Path(__file__).resolve().parents[3] / "knowledge_base"


class RuleStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ComplianceRule:
    rule_id: str
    title: str
    description: str
    severity: str
    category: str
    affected_vendor: list[str]
    affected_product: list[str]
    config_check_logic: dict[str, Any]
    pass_condition: str
    fail_condition: str
    evidence_required: list[str]
    remediation: str
    secure_config_example: str
    references: list[dict[str, str]]
    mapped_standards: list[dict[str, str]]
    version: str
    status: str


@dataclass(frozen=True)
class RuleEvaluation:
    rule_id: str
    title: str
    status: RuleStatus
    severity: str
    category: str
    evidence: list[str]
    remediation: str
    secure_config_example: str
    mapped_standards: list[dict[str, str]]
    references: list[dict[str, str]]


class ComplianceRuleEngine:
    """Deterministic rule engine for AKIE-style compliance rules.

    AI must not decide PASS or FAIL. This engine only evaluates explicit JSON logic
    against normalized device configuration dictionaries.
    """

    def __init__(self, knowledge_base: Path | None = None) -> None:
        self.knowledge_base = knowledge_base or DEFAULT_KNOWLEDGE_BASE
        self.rules_path = self.knowledge_base / "rules"

    def load_rules(self) -> list[ComplianceRule]:
        rules_by_id: dict[str, ComplianceRule] = {}
        for path in [*sorted(self.rules_path.glob("*.json")), *sorted((self.rules_path / "approved").glob("*.json"))]:
            payload = json.loads(path.read_text(encoding="utf-8"))
            payload = {key: value for key, value in payload.items() if key in _RULE_FIELDS}
            rule = ComplianceRule(**payload)
            if rule.status in {"active", "approved"}:
                rules_by_id[rule.rule_id] = rule
        return list(rules_by_id.values())

    def evaluate(self, device_config: dict[str, Any]) -> dict[str, Any]:
        results = [self.evaluate_rule(rule, device_config) for rule in self.load_rules()]
        counts = {status.value.lower(): len([item for item in results if item.status == status]) for status in RuleStatus}
        compliance_mapping: dict[str, set[str]] = defaultdict(set)
        for result in results:
            for mapping in result.mapped_standards:
                compliance_mapping[mapping["standard"]].add(mapping["control"])

        return {
            "device_name": device_config.get("device_name") or device_config.get("system_settings", {}).get("hostname") or "Unknown",
            "vendor": device_config.get("vendor", "unknown"),
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "total_rules": len(results),
            "passed": counts["pass"],
            "failed": counts["fail"],
            "not_applicable": counts["not_applicable"],
            "unknown": counts["unknown"],
            "findings": [self._result_dict(result) for result in results],
            "compliance_mapping": {
                standard: sorted(controls)
                for standard, controls in sorted(compliance_mapping.items())
            },
        }

    def evaluate_rule(self, rule: ComplianceRule, config: dict[str, Any]) -> RuleEvaluation:
        if not self._applies(rule, config):
            status = RuleStatus.NOT_APPLICABLE
            evidence = [f"Vendor/product not in scope for {rule.rule_id}."]
        else:
            status, evidence = self._evaluate_logic(rule.config_check_logic, config)
        return RuleEvaluation(
            rule_id=rule.rule_id,
            title=rule.title,
            status=status,
            severity=rule.severity,
            category=rule.category,
            evidence=evidence,
            remediation=rule.remediation,
            secure_config_example=rule.secure_config_example,
            mapped_standards=rule.mapped_standards,
            references=rule.references,
        )

    def _applies(self, rule: ComplianceRule, config: dict[str, Any]) -> bool:
        vendor = str(config.get("vendor", "unknown"))
        product = str(config.get("product", "firewall")).lower()
        vendor_match = "all" in rule.affected_vendor or vendor in rule.affected_vendor
        generic_products = {"firewall", "router", "security-gateway"}
        product_match = (
            "all" in rule.affected_product
            or bool(generic_products.intersection({item.lower() for item in rule.affected_product}))
            or any(item.lower() in product for item in rule.affected_product)
        )
        return vendor_match and product_match

    def _evaluate_logic(self, logic: dict[str, Any], config: dict[str, Any]) -> tuple[RuleStatus, list[str]]:
        operator = logic["operator"]
        if operator == "policy_no_any_any":
            return self._policy_no_any_any(config)
        if operator == "management_restricted":
            return self._management_restricted(logic, config)

        path = logic.get("path", "")
        value = self._path(config, path)
        if value is _MISSING:
            return RuleStatus.UNKNOWN, [f"{path} was not present in normalized configuration."]

        expected_values = logic.get("values", [logic.get("value")])
        if operator == "field_equals":
            return self._status(value == logic.get("value"), path, value, logic.get("value"))
        if operator == "field_not_equals":
            return self._status(value != logic.get("value"), path, value, logic.get("value"))
        if operator == "field_contains":
            passed = any(self._contains(value, expected) for expected in expected_values)
            return self._status(passed, path, value, expected_values)
        if operator == "field_not_contains":
            passed = not any(self._contains(value, expected) for expected in expected_values)
            return self._status(passed, path, value, expected_values)
        if operator == "field_exists":
            return self._status(value is not _MISSING, path, value, "exists")
        if operator == "field_non_empty":
            return self._status(bool(value), path, value, "non-empty")
        if operator == "field_lte":
            return self._numeric_compare(value, logic.get("value"), path, "lte")
        if operator == "field_gte":
            return self._numeric_compare(value, logic.get("value"), path, "gte")
        return RuleStatus.UNKNOWN, [f"Unsupported operator {operator}."]

    def _policy_no_any_any(self, config: dict[str, Any]) -> tuple[RuleStatus, list[str]]:
        policies = config.get("security_policies")
        if policies is None:
            return RuleStatus.UNKNOWN, ["security_policies was not present in normalized configuration."]
        failing = []
        for policy in policies:
            if policy.get("disabled") or policy.get("action") != "allow":
                continue
            if self._has_any(policy.get("sources")) and self._has_any(policy.get("destinations")) and self._has_any(policy.get("services")):
                failing.append(policy.get("name") or policy.get("id") or "unnamed policy")
        if failing:
            return RuleStatus.FAIL, [f"ANY-ANY allow policies: {', '.join(failing)}"]
        return RuleStatus.PASS, ["No enabled ANY-ANY allow policy was found."]

    def _management_restricted(self, logic: dict[str, Any], config: dict[str, Any]) -> tuple[RuleStatus, list[str]]:
        path = logic.get("restriction_path", "management_access.allowed_sources")
        sources = self._path(config, path)
        if sources is _MISSING:
            return RuleStatus.UNKNOWN, [f"{path} was not present in normalized configuration."]
        if not sources:
            return RuleStatus.FAIL, [f"{path} is empty."]
        if self._has_any(sources):
            return RuleStatus.FAIL, [f"{path} includes unrestricted source {sources}."]
        return RuleStatus.PASS, [f"{path} is restricted to {sources}."]

    def _path(self, data: dict[str, Any], path: str) -> Any:
        current: Any = data
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return _MISSING
        return current

    def _contains(self, value: Any, expected: Any) -> bool:
        if isinstance(value, list):
            return str(expected).lower() in {str(item).lower() for item in value}
        return str(expected).lower() in str(value).lower()

    def _has_any(self, values: Any) -> bool:
        if not values:
            return True
        if not isinstance(values, list):
            values = [values]
        lowered = {str(item).lower() for item in values}
        # A negated value -- "not:X", everything except X -- is as broad.
        return bool({"any", "all", "0.0.0.0/0", "::/0"}.intersection(lowered)) or any(
            item.startswith("not:") for item in lowered
        )

    def _numeric_compare(self, value: Any, expected: Any, path: str, operator: str) -> tuple[RuleStatus, list[str]]:
        try:
            actual = float(value)
            target = float(expected)
        except (TypeError, ValueError):
            return RuleStatus.UNKNOWN, [f"{path} value {value!r} is not numeric."]
        passed = actual <= target if operator == "lte" else actual >= target
        return self._status(passed, path, actual, target)

    def _status(self, passed: bool, path: str, value: Any, expected: Any) -> tuple[RuleStatus, list[str]]:
        status = RuleStatus.PASS if passed else RuleStatus.FAIL
        return status, [f"{path}: actual={value!r}, expected={expected!r}"]

    def _result_dict(self, result: RuleEvaluation) -> dict[str, Any]:
        return {
            "rule_id": result.rule_id,
            "title": result.title,
            "status": result.status.value,
            "severity": result.severity,
            "category": result.category,
            "evidence": result.evidence,
            "remediation": result.remediation,
            "secure_config_example": result.secure_config_example,
            "mapped_standards": result.mapped_standards,
            "references": result.references,
        }


class _Missing:
    pass


_MISSING = _Missing()
_RULE_FIELDS = {field.name for field in fields(ComplianceRule)}
