import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from frr.domain.common_model import CommonFirewallModel, FirewallVendor
from frr.domain.findings import BenchmarkProfile


AKIE_BENCHMARK_PATH = Path(__file__).resolve().parents[1] / "data" / "akie" / "benchmark_catalog.json"
AKIE_BENCHMARK_SOURCE_PATH = Path(__file__).resolve().parents[1] / "data" / "akie" / "benchmark_sources.json"


@dataclass(frozen=True)
class BenchmarkDefinition:
    id: str
    name: str
    version: str
    status: str
    category: str
    applies_to: tuple[FirewallVendor | str, ...]
    description: str
    virtual_constructs: tuple[str, ...] = ()
    control_count: int = 0
    executable_control_count: int = 0
    source: str | None = None
    source_url: str | None = None
    source_status: str = "internal-mapping"
    coverage_status: str = "mapped-executable"
    coverage_note: str | None = None


class BenchmarkCatalog:
    def __init__(self, path: Path | None = None, source_path: Path | None = None) -> None:
        self.path = path or AKIE_BENCHMARK_PATH
        self.source_path = source_path or AKIE_BENCHMARK_SOURCE_PATH
        self._sources = self._load_sources()
        self._definitions = self._load_definitions()

    def profiles_for(self, contexts: list[CommonFirewallModel]) -> list[BenchmarkProfile]:
        vendors = {context.vendor for context in contexts}
        profiles: list[BenchmarkProfile] = []
        for definition in self._definitions:
            if not self._applies(definition, vendors):
                continue
            matching_contexts = [
                context.context_name or context.device_name or "Default"
                for context in contexts
                if "all" in definition.applies_to or context.vendor in definition.applies_to
            ]
            profiles.append(
                BenchmarkProfile(
                    name=definition.name,
                    category=definition.category,
                    applies_to=sorted(set(matching_contexts)),
                    description=definition.description,
                    virtual_constructs=list(definition.virtual_constructs),
                    version=definition.version,
                    status=definition.status,
                    control_count=definition.control_count,
                    executable_control_count=definition.executable_control_count,
                    source=definition.source,
                    source_url=definition.source_url,
                    source_status=definition.source_status,
                    coverage_status=definition.coverage_status,
                    coverage_note=definition.coverage_note,
                )
            )
        return profiles

    def names_for_context(self, context: CommonFirewallModel) -> list[str]:
        return [
            profile.name
            for profile in self.profiles_for([context])
        ]

    def _applies(self, definition: BenchmarkDefinition, vendors: set[FirewallVendor]) -> bool:
        return "all" in definition.applies_to or any(vendor in definition.applies_to for vendor in vendors)

    def _load_definitions(self) -> list[BenchmarkDefinition]:
        raw = self.path.read_bytes()
        payload = json.loads(raw.decode("utf-8"))
        self.catalog_version: str | None = payload.get("catalog_version")
        self.fingerprint = sha256(raw).hexdigest()[:12]
        definitions: list[BenchmarkDefinition] = []
        for item in payload.get("benchmarks", []):
            if item.get("status", "active") != "active":
                continue
            controls = item.get("controls", [])
            mapped_rule_ids = item.get("mapped_rule_ids", [])
            control_count = len(controls) + len(mapped_rule_ids)
            executable_control_count = len([control for control in controls if control.get("enabled", True)]) + len(mapped_rule_ids)
            metadata = self._transparency_metadata(item, control_count, executable_control_count)
            definitions.append(
                BenchmarkDefinition(
                    id=item["id"],
                    name=item["name"],
                    version=item["version"],
                    status=item.get("status", "active"),
                    category=item["category"],
                    applies_to=tuple(self._vendor(value) for value in item.get("applies_to", [])),
                    description=item["description"],
                    virtual_constructs=tuple(item.get("virtual_constructs", [])),
                    control_count=control_count,
                    executable_control_count=executable_control_count,
                    source=metadata["source"],
                    source_url=metadata["source_url"],
                    source_status=metadata["source_status"],
                    coverage_status=metadata["coverage_status"],
                    coverage_note=metadata["coverage_note"],
                )
            )
        return definitions

    def _vendor(self, value: str) -> FirewallVendor | str:
        if value == "all":
            return value
        return FirewallVendor(value)

    def _load_sources(self) -> dict[str, dict[str, str | None]]:
        if not self.source_path.exists():
            return {}
        payload = json.loads(self.source_path.read_text(encoding="utf-8"))
        return {
            item["id"]: {
                "source": item.get("name"),
                "source_url": item.get("url"),
                "source_status": item.get("source_status"),
                "coverage_note": item.get("coverage_note"),
            }
            for item in payload.get("sources", [])
        }

    def _transparency_metadata(
        self,
        item: dict,
        control_count: int,
        executable_control_count: int,
    ) -> dict[str, str | None]:
        category = item.get("category", "internal")
        source_metadata = self._sources.get(
            item.get("source_ref") or self._default_source_ref(item),
            {},
        )
        default_source = source_metadata.get("source") or {
            "internal": "FICORE benchmark catalog",
            "standard": "FICORE control mapping to public standard requirements",
            "vulnerability": "FICORE vulnerability source mapping",
            "vendor-vulnerability": "FICORE vendor advisory mapping",
            "vendor": "FICORE vendor best-practice profile mapping",
        }.get(category, "FICORE benchmark mapping")
        default_source_status = {
            "internal": "internal-baseline",
            "standard": "control-mapping",
            "vulnerability": "external-source-mapping",
            "vendor-vulnerability": "external-source-mapping",
            "vendor": "vendor-profile-mapping",
        }.get(category, "control-mapping")
        if executable_control_count == 0:
            coverage_status = "reference-only"
        elif executable_control_count == control_count:
            coverage_status = "mapped-executable"
        else:
            coverage_status = "partially-executable"
        default_note = (
            "Mapped to FICORE executable checks. This is not a full official certification benchmark "
            "unless an official benchmark package is imported, mapped, and assessor-reviewed."
        )
        return {
            "source": item.get("source", default_source),
            "source_url": item.get("source_url", source_metadata.get("source_url")),
            "source_status": item.get("source_status", source_metadata.get("source_status") or default_source_status),
            "coverage_status": item.get("coverage_status", coverage_status),
            "coverage_note": item.get("coverage_note", source_metadata.get("coverage_note") or default_note),
        }

    def _default_source_ref(self, item: dict) -> str:
        benchmark_id = item.get("id", "")
        category = item.get("category", "internal")
        if benchmark_id.startswith("pci-dss"):
            return "pci-dss-4.0.1"
        if benchmark_id.startswith("nist-800-53"):
            return "nist-sp-800-53-r5"
        if benchmark_id.startswith("cis-controls"):
            return "cis-controls-v8"
        if benchmark_id.startswith("nvd"):
            return "nist-nvd"
        if benchmark_id.startswith("cisco-psirt"):
            return "cisco-psirt"
        if category == "vendor":
            return "vendor-best-practice-mapping"
        if category == "internal":
            return "frr-akie"
        return "frr-control-mapping"
