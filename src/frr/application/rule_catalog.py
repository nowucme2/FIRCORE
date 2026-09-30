import json
from pathlib import Path

from pydantic import BaseModel, Field

from frr.domain.findings import ComplianceMapping, Reference, Severity


AKIE_BENCHMARK_PATH = Path(__file__).resolve().parents[1] / "data" / "akie" / "benchmark_catalog.json"


class RuleDefinition(BaseModel):
    id: str
    enabled: bool = True
    benchmarks: list[str] = Field(default_factory=list)
    title: str
    severity: Severity
    description: str
    #: What to do about it, written for this control. The keyword-matched
    #: fallback in the explanation engine produced boilerplate for most
    #: controls -- "review the evidence and remediate according to approved
    #: firewall standards" told the reader nothing they did not already know.
    recommendation: str | None = None
    #: What this specific weakness lets happen, written for this control.  The
    #: keyword cascade in the explanation engine matched words in the title, so
    #: "OSPF link-state database" drew the *database service* impact and "VPN
    #: cryptographic baseline" drew the *time synchronisation* one.  An impact
    #: paragraph that does not describe the finding above it discredits the
    #: whole report, so it is keyed on the control id like ``recommendation``.
    impact: str | None = None
    #: Nipper's two remediation axes.  ``ease`` is how much work an attacker
    #: needs, which with severity gives the Impact x Ease matrix; ``fix`` is how
    #: much work remediation needs, which is what turns a finding list into a
    #: plan.  Severity alone told a client how bad a thing is and nothing about
    #: whether to do it this week.
    #: ``manual_validation`` where this control reports the *absence* of a
    #: setting from the export.  It used to be inferred from the control's own
    #: wording -- ``_classify_finding`` looked for "not confirmed", "not
    #: extracted", "not detected" in the title -- so renaming a control for
    #: clarity silently turned its findings into proven failures.  A control
    #: that cannot be settled from the file says so here.
    assessment: str | None = None
    ease: str = "moderate"      # trivial | easy | moderate | difficult
    fix: str = "planned"        # quick | planned | involved
    compliance: list[ComplianceMapping] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)


class RuleCatalog:
    def __init__(self, rules: dict[str, RuleDefinition]) -> None:
        self.rules = rules

    @classmethod
    def load(cls, path: Path | None = None) -> "RuleCatalog":
        rule_path = path or cls.load_path()
        payload = json.loads(rule_path.read_text(encoding="utf-8"))
        rules = cls._rules_from_payload(payload)
        return cls(rules)

    @classmethod
    def load_path(cls) -> Path:
        return AKIE_BENCHMARK_PATH

    def get(self, rule_id: str) -> RuleDefinition:
        try:
            return self.rules[rule_id]
        except KeyError as exc:
            raise KeyError(f"Rule {rule_id} is missing from the rule catalog.") from exc

    @classmethod
    def _rules_from_payload(cls, payload: dict) -> dict[str, RuleDefinition]:
        if "rules" in payload:
            return {
                item["id"]: RuleDefinition.model_validate(item)
                for item in payload.get("rules", [])
            }
        rules: dict[str, RuleDefinition] = {}
        for benchmark in payload.get("benchmarks", []):
            if benchmark.get("status", "active") != "active":
                continue
            benchmark_name = benchmark["name"]
            for control in benchmark.get("controls", []):
                rule_payload = {
                    **control,
                    "benchmarks": [benchmark_name, *control.get("benchmarks", [])],
                }
                rules[control["id"]] = RuleDefinition.model_validate(rule_payload)
        return rules
