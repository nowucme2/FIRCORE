import argparse
import difflib
import hashlib
import json
import shutil
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen


DEFAULT_KNOWLEDGE_BASE = Path(__file__).resolve().parents[3] / "knowledge_base"


@dataclass(frozen=True)
class KnowledgeSource:
    source_id: str
    name: str
    type: str
    official_url: str
    version: str
    fetch_method: str
    checksum: str | None
    last_checked: str | None
    last_changed: str | None
    owner: str
    status: str


class SourceRegistry:
    def __init__(self, knowledge_base: Path | None = None) -> None:
        self.knowledge_base = knowledge_base or DEFAULT_KNOWLEDGE_BASE
        self.path = self.knowledge_base / "sources.yaml"

    def load(self) -> list[KnowledgeSource]:
        return [KnowledgeSource(**item) for item in _read_sources_yaml(self.path)]

    def save(self, sources: list[KnowledgeSource]) -> None:
        lines = ["sources:"]
        for source in sources:
            lines.append(f"  - source_id: {source.source_id}")
            for key in [
                "name",
                "type",
                "official_url",
                "version",
                "fetch_method",
                "checksum",
                "last_checked",
                "last_changed",
                "owner",
                "status",
            ]:
                value = getattr(source, key)
                lines.append(f"    {key}: {value or ''}")
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def get(self, source_id: str) -> KnowledgeSource:
        for source in self.load():
            if source.source_id == source_id:
                return source
        raise KeyError(source_id)


class SourceMonitor:
    def __init__(self, knowledge_base: Path | None = None) -> None:
        self.knowledge_base = knowledge_base or DEFAULT_KNOWLEDGE_BASE
        self.registry = SourceRegistry(self.knowledge_base)

    def check_sources(self) -> list[dict[str, str]]:
        sources = self.registry.load()
        updated_sources: list[KnowledgeSource] = []
        results: list[dict[str, str]] = []
        now = _now()
        for source in sources:
            content = self._fetch(source)
            checksum = _sha256(content)
            changed = bool(source.checksum and source.checksum != checksum)
            raw_path = self._store_raw(source, content, checksum)
            updated_sources.append(
                KnowledgeSource(
                    **{
                        **source.__dict__,
                        "checksum": checksum,
                        "last_checked": now,
                        "last_changed": now if changed or not source.checksum else source.last_changed,
                    }
                )
            )
            results.append(
                {
                    "source_id": source.source_id,
                    "changed": str(changed).lower(),
                    "checksum": checksum,
                    "raw_path": str(raw_path.relative_to(self.knowledge_base)),
                }
            )
        self.registry.save(updated_sources)
        return results

    def _fetch(self, source: KnowledgeSource) -> bytes:
        if source.fetch_method == "manual_upload":
            return f"{source.source_id}:{source.version}:{source.official_url}".encode("utf-8")
        if source.official_url.startswith("file://"):
            return Path(source.official_url.removeprefix("file://")).read_bytes()
        request = Request(source.official_url, headers={"User-Agent": "FRR-AKIE/0.1"})
        with urlopen(request, timeout=20) as response:
            return response.read()

    def _store_raw(self, source: KnowledgeSource, content: bytes, checksum: str) -> Path:
        safe_version = _safe(source.version or "current")
        target_dir = self.knowledge_base / "raw_sources" / _safe(source.source_id) / safe_version
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / f"{checksum[:12]}.raw"
        target.write_bytes(content)
        return target


class ChangeDetector:
    def __init__(self, knowledge_base: Path | None = None) -> None:
        self.knowledge_base = knowledge_base or DEFAULT_KNOWLEDGE_BASE

    def diff_source(self, source_id: str) -> dict[str, str]:
        raw_files = sorted((self.knowledge_base / "raw_sources" / source_id).rglob("*.raw"))
        if len(raw_files) < 2:
            return {
                "source_id": source_id,
                "impact_level": "low",
                "summary": "Not enough source versions to diff.",
                "diff": "",
            }
        old_text = _extract_text(raw_files[-2])
        new_text = _extract_text(raw_files[-1])
        diff_lines = list(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), lineterm=""))
        impact = "high" if len(diff_lines) > 100 else "medium" if diff_lines else "low"
        return {
            "source_id": source_id,
            "impact_level": impact,
            "summary": f"{len(diff_lines)} diff line(s) detected.",
            "diff": "\n".join(diff_lines[:200]),
        }


class RuleCandidateGenerator:
    def __init__(self, knowledge_base: Path | None = None) -> None:
        self.knowledge_base = knowledge_base or DEFAULT_KNOWLEDGE_BASE

    def generate_candidates(self, source_id: str) -> list[Path]:
        diff = ChangeDetector(self.knowledge_base).diff_source(source_id)
        review_dir = self.knowledge_base / "review_queue"
        pending_dir = self.knowledge_base / "rules" / "pending_review"
        review_dir.mkdir(parents=True, exist_ok=True)
        pending_dir.mkdir(parents=True, exist_ok=True)
        candidate_id = f"FRR-CANDIDATE-{source_id.upper().replace('-', '_')}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        candidate = {
            "rule_id": candidate_id,
            "title": f"Candidate rule from {source_id} source change",
            "description": diff["summary"],
            "severity": diff["impact_level"],
            "category": "source-update",
            "affected_vendor": ["all"],
            "affected_product": ["firewall"],
            "config_check_logic": {"operator": "field_exists", "path": "device_name"},
            "pass_condition": "Reviewer must replace this candidate logic before approval.",
            "fail_condition": "Reviewer has not finalized deterministic logic.",
            "evidence_required": ["source_diff"],
            "remediation": "Review official source change and author deterministic check logic.",
            "secure_config_example": "To be completed by reviewer.",
            "references": [{"title": source_id, "source": "AKIE source monitor"}],
            "mapped_standards": [{"standard": source_id, "control": "TBD", "description": diff["summary"]}],
            "version": "pending",
            "status": "pending_review",
            "rule_version": "pending",
            "source_version": "pending",
            "effective_date": None,
            "deprecated_date": None,
            "changelog": [diff["summary"]],
            "approved_by": None,
            "approved_at": None
        }
        candidate_path = pending_dir / f"{candidate_id}.json"
        candidate_path.write_text(json.dumps(candidate, indent=2), encoding="utf-8")
        review_path = review_dir / f"{candidate_id}.json"
        review_path.write_text(
            json.dumps(
                {
                    "review_id": candidate_id,
                    "source_name": source_id,
                    "old_version": "previous",
                    "new_version": "latest",
                    "changed_control_text": diff["diff"],
                    "proposed_rule_change": candidate,
                    "affected_vendors_products": ["all firewalls"],
                    "risk_impact": diff["impact_level"],
                    "reviewer_decision": "needs_review",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return [candidate_path, review_path]


class RulePublisher:
    def __init__(self, knowledge_base: Path | None = None) -> None:
        self.knowledge_base = knowledge_base or DEFAULT_KNOWLEDGE_BASE
        self.rules_dir = self.knowledge_base / "rules"

    def review_list(self) -> list[Path]:
        queue = self.knowledge_base / "review_queue"
        return sorted(queue.glob("*.json")) if queue.exists() else []

    def approve_rule(self, rule_id: str, reviewer: str = "local-admin") -> Path:
        source = self._find_rule(rule_id, "pending_review")
        payload = json.loads(source.read_text(encoding="utf-8"))
        payload["status"] = "approved"
        payload["approved_by"] = reviewer
        payload["approved_at"] = _now()
        payload["effective_date"] = payload.get("effective_date") or _now().split("T")[0]
        target = self.rules_dir / "approved" / source.name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        source.unlink()
        return target

    def reject_rule(self, rule_id: str) -> Path:
        source = self._find_rule(rule_id, "pending_review")
        payload = json.loads(source.read_text(encoding="utf-8"))
        payload["status"] = "rejected"
        target = self.rules_dir / "rejected" / source.name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        source.unlink()
        return target

    def publish_approved(self) -> Path:
        package = self._rollback_package()
        # Publishing is intentionally conservative: approved rules already live
        # in the production pack. This method creates rollback evidence and
        # validates that approved JSON files are readable.
        for path in sorted((self.rules_dir / "approved").glob("*.json")):
            json.loads(path.read_text(encoding="utf-8"))
        return package

    def rollback(self, version: str) -> Path:
        package = self.knowledge_base / "rollback" / version
        if not package.exists():
            raise FileNotFoundError(version)
        restored = self.knowledge_base / "rollback" / f"restored-{version}.txt"
        restored.write_text(f"Rollback package available at {package}", encoding="utf-8")
        return restored

    def _find_rule(self, rule_id: str, folder: str) -> Path:
        for path in (self.rules_dir / folder).glob("*.json"):
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload.get("rule_id") == rule_id:
                return path
        raise FileNotFoundError(rule_id)

    def _rollback_package(self) -> Path:
        version = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        target = self.knowledge_base / "rollback" / version
        target.mkdir(parents=True, exist_ok=True)
        approved = self.rules_dir / "approved"
        if approved.exists():
            for path in approved.glob("*.json"):
                shutil.copy2(path, target / path.name)
        return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kb")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check-sources")
    diff = sub.add_parser("diff-source")
    diff.add_argument("--source", required=True)
    candidates = sub.add_parser("generate-candidates")
    candidates.add_argument("--source", required=True)
    sub.add_parser("review-list")
    approve = sub.add_parser("approve-rule")
    approve.add_argument("rule_id")
    reject = sub.add_parser("reject-rule")
    reject.add_argument("rule_id")
    sub.add_parser("publish-approved")
    rollback = sub.add_parser("rollback")
    rollback.add_argument("version")

    args = parser.parse_args(argv)
    kb = DEFAULT_KNOWLEDGE_BASE
    if args.command == "check-sources":
        print(json.dumps(SourceMonitor(kb).check_sources(), indent=2))
    elif args.command == "diff-source":
        print(json.dumps(ChangeDetector(kb).diff_source(args.source), indent=2))
    elif args.command == "generate-candidates":
        print(json.dumps([str(path) for path in RuleCandidateGenerator(kb).generate_candidates(args.source)], indent=2))
    elif args.command == "review-list":
        print(json.dumps([str(path) for path in RulePublisher(kb).review_list()], indent=2))
    elif args.command == "approve-rule":
        print(RulePublisher(kb).approve_rule(args.rule_id))
    elif args.command == "reject-rule":
        print(RulePublisher(kb).reject_rule(args.rule_id))
    elif args.command == "publish-approved":
        print(RulePublisher(kb).publish_approved())
    elif args.command == "rollback":
        print(RulePublisher(kb).rollback(args.version))
    return 0


def _read_sources_yaml(path: Path) -> list[dict[str, str | None]]:
    sources: list[dict[str, str | None]] = []
    current: dict[str, str | None] | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.rstrip()
        if not line or line.strip() == "sources:":
            continue
        stripped = line.strip()
        if stripped.startswith("- "):
            if current:
                sources.append(current)
            current = {}
            stripped = stripped[2:]
        if ":" in stripped and current is not None:
            key, value = stripped.split(":", 1)
            value = value.strip()
            current[key.strip()] = value or None
    if current:
        sources.append(current)
    return sources


def _extract_text(path: Path) -> str:
    data = path.read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="ignore")


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _safe(value: str) -> str:
    return "".join(char if char.isalnum() or char in "._-" else "-" for char in value)[:80]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


if __name__ == "__main__":
    sys.exit(main())
