import hashlib
import json
import re

from frr.domain.findings import ExplainedFinding


_RULE_ID = re.compile(r"(?:^|:)(FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*)(?::|$)")


def finding_fingerprint(finding: ExplainedFinding) -> str:
    """Return a stable remediation identity independent of policy numbering/naming."""
    match = _RULE_ID.search(finding.id)
    rule_id = match.group(1) if match else finding.id.split(":", 1)[0]
    payload = {
        "rule_id": rule_id,
        "device": (finding.device_name or "").lower(),
        "context": (finding.context_name or "").lower(),
        "context_type": (finding.context_type or "").lower(),
        "interface": (finding.interface_name or "").lower(),
        "zone": (finding.zone or "").lower(),
        "direction": (finding.direction or "").lower(),
        "vlan": finding.vlan_id,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def finding_policy_id(finding_id: str, policy_ids) -> str | None:
    """The rule a finding is about, read from the finding's id; ``None`` if none.

    The id is ``[context:]CONTROL-ID:subject[:detail]`` and the subject may be
    a rule id that itself holds colons -- a FortiGate rule is
    ``FGT-EDGE:policy-10`` -- or follow a scope (``FRR-POLICY-003:scope:rule``).
    Splitting the id on colons and looking for a part equal to the rule id
    therefore never found a FortiGate rule, and every one of them read as
    having no finding. The longest run of parts after the control id that is
    a known rule id wins.
    """
    match = _RULE_ID.search(finding_id)
    subject = finding_id[match.end():] if match else finding_id
    parts = subject.split(":")
    for length in range(len(parts), 0, -1):
        for start in range(len(parts) - length + 1):
            candidate = ":".join(parts[start:start + length])
            if candidate in policy_ids:
                return candidate
    return None
