"""Map CIS rules to Defender for Cloud recommendations using catalogue data only.

Traces each CIS v6.0.0 rule via the Azure Policy ID that CIS lists for it:
(1) is that policy in the assigned MCSB initiative (SecurityCenterBuiltIn), and
with which effect; (2) which Defender assessment (recommendation) is backed by
that policy, and its severity. Then inventories every storage-account
recommendation in the catalogue with the same information.

Reads definitions and assignment configuration only - no assessment results.
"""

import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "evaluation"

# Policy IDs as listed in each rule's "Audit from Azure Policy" section, CIS v6.0.0.
CIS_POLICY = {
    "9.3.8": "4fa4b6c0-31ca-4c0d-b10d-24b96f62a751",
    "9.3.2.2": "b2982f36-99f2-4db5-8eff-283140c09693",
    "9.3.1.3": "8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54",
    "9.3.4": "404c3081-a854-4457-ae30-26a93ef643f9",
    "9.3.6": "fe83a0eb-a853-422d-aac2-1bffd182c5d0",
    "9.3.7": "92a89a79-6c52-4a7e-a03f-61306fc49312",
    "9.2.1": None,  # CIS v6.0.0 lists no Azure Policy for this rule
}
PARAM_REF = re.compile(r"\[parameters\('([^']+)'\)\]")
UNSET = object()


def az(*args: str):
    """Run an az command and return parsed JSON output."""
    result = subprocess.run(
        ["az", *args, "-o", "json"], check=True, capture_output=True, text=True
    )
    return json.loads(result.stdout)


def guid(resource_id: str) -> str:
    return resource_id.rsplit("/", 1)[-1].lower()


def field(obj: dict, name: str):
    """Read a field whether or not the CLI flattened 'properties'."""
    return obj.get(name, (obj.get("properties") or {}).get(name))


_default_cache: dict[str, str] = {}


def policy_default_effect(policy_guid: str) -> str:
    """Effect a policy uses when the initiative does not set one."""
    if policy_guid not in _default_cache:
        definition = az("policy", "definition", "show", "--name", policy_guid)
        effect = ((definition.get("parameters") or {}).get("effect") or {}).get("defaultValue")
        if effect is None:
            effect = ((definition.get("policyRule") or {}).get("then") or {}).get("effect")
        _default_cache[policy_guid] = f"{effect} (policy default)"
    return _default_cache[policy_guid]


def main() -> None:
    assignment = az("policy", "assignment", "show", "--name", "SecurityCenterBuiltIn")
    setdef = az("policy", "set-definition", "show", "--name", guid(assignment["policyDefinitionId"]))
    a_params = assignment.get("parameters") or {}
    s_params = setdef.get("parameters") or {}

    # policy GUID -> effect set by the assigned initiative (UNSET if it defers to the policy)
    in_set: dict[str, object] = {}
    for ref in setdef["policyDefinitions"]:
        effect = ((ref.get("parameters") or {}).get("effect") or {}).get("value", UNSET)
        if isinstance(effect, str) and (m := PARAM_REF.fullmatch(effect)):
            p = m.group(1)
            effect = (a_params.get(p) or {}).get("value", (s_params.get(p) or {}).get("defaultValue", UNSET))
        in_set[guid(ref["policyDefinitionId"])] = effect

    def effect_of(pol: str) -> str:
        if pol not in in_set:
            return "NOT IN INITIATIVE"
        value = in_set[pol]
        return policy_default_effect(pol) if value is UNSET or value is None else str(value)

    metas = az("security", "assessment-metadata", "list")
    by_policy: dict[str, list[dict]] = {}
    for meta in metas:
        pid = field(meta, "policyDefinitionId")
        if pid:
            by_policy.setdefault(guid(pid), []).append(meta)

    lines = [
        f"Defender catalogue mapping | generated (UTC) {datetime.now(timezone.utc):%Y-%m-%d %H:%M}",
        f"Initiative: {setdef.get('displayName')} | version {setdef.get('version', 'n/a')} | {len(in_set)} policies",
        "",
        "== Per CIS rule (via CIS-listed policy) ==",
    ]
    for rule, pol in CIS_POLICY.items():
        if pol is None:
            lines.append(f"{rule:<8} CIS lists no Azure Policy -> no traceable Defender recommendation")
            continue
        recs = by_policy.get(pol, [])
        rec_text = "; ".join(f"{field(r, 'displayName')} [{field(r, 'severity')}]" for r in recs) or "NO RECOMMENDATION"
        lines.append(f"{rule:<8} policy {pol} | effect: {effect_of(pol)} | recommendation: {rec_text}")

    lines += ["", "== All storage-account recommendations in catalogue ==",
              "in_initiative | effect | severity | recommendation | policy"]
    storage = [m for m in metas if "storage account" in (field(m, "displayName") or "").lower()]
    for m in sorted(storage, key=lambda x: field(x, "displayName") or ""):
        pid = field(m, "policyDefinitionId")
        pol = guid(pid) if pid else None
        status = "no policy" if pol is None else ("YES" if pol in in_set else "no")
        eff = "-" if pol is None or pol not in in_set else effect_of(pol)
        lines.append(f"{status:<13} | {eff} | {field(m, 'severity')} | {field(m, 'displayName')} | {pol}")

    report = "\n".join(lines) + "\n"
    out = OUT_DIR / f"{datetime.now(timezone.utc):%Y-%m-%d}_defender_catalogue.txt"
    out.write_text(report, encoding="utf-8")
    print(report)
    print(f"Written to {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
