"""Verify the network + IAM extension lab against groundtruth/register_ext.csv using the Azure CLI.

Independent of azprio (SDK): reads NSGs and custom roles through `az` and evaluates CIS v6.0.0
audit conditions directly.
7.1/7.2: an inbound Allow rule with protocol TCP or *, destination port equal to or a range
including 3389 (22), "*" or empty, and source "*", "0.0.0.0", "Internet", "Any" or ending in
"/0". Singular fields are used if set, otherwise the plural lists (as in the CIS query).
5.4: a custom role whose actions contain "*" and whose assignable scopes include a subscription.
Invariants (ethics P196836): every NSG unattached; every lab role has zero assignments.
Writes no subscription or tenant identifiers. Exits non-zero on any problem.

Usage: python tools/verify_ext.py [label]   (default label: lab-ext-v1)
"""

import csv
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RG = "rg-misconfig-lab"
OUT_DIR = ROOT / "results" / "verification"
INTERNET = {"*", "0.0.0.0", "internet", "any"}
SUB_SCOPE = re.compile(r"^/subscriptions/[^/]+/?$", re.I)


def az(*args: str):
    result = subprocess.run(["az", *args, "-o", "json"], check=True, capture_output=True, text=True)
    return json.loads(result.stdout or "[]")


def field(obj: dict, name: str):
    """Read a field whether or not the CLI flattened 'properties'."""
    return obj.get(name, (obj.get("properties") or {}).get(name))


def values(rule: dict, singular: str, plural: str) -> list[str]:
    one = field(rule, singular)
    if one not in (None, ""):
        return [str(one)]
    return [str(v) for v in (field(rule, plural) or [])] or [""]


def port_matches(spec: str, port: int) -> bool:
    spec = spec.strip()
    if spec in ("*", ""):
        return True
    if "-" in spec:
        low, high = spec.split("-", 1)
        return int(low) <= port <= int(high)
    return spec == str(port)


def internet_source(source: str) -> bool:
    s = source.strip().lower()
    return s in INTERNET or s.endswith("/0")


def exposes(nsg: dict, port: int) -> bool:
    for rule in field(nsg, "securityRules") or []:
        if str(field(rule, "access")).lower() != "allow" or str(field(rule, "direction")).lower() != "inbound":
            continue
        if str(field(rule, "protocol")).lower() not in ("tcp", "*"):
            continue
        ports = values(rule, "destinationPortRange", "destinationPortRanges")
        sources = values(rule, "sourceAddressPrefix", "sourceAddressPrefixes")
        if any(port_matches(p, port) for p in ports) and any(internet_source(s) for s in sources):
            return True
    return False


def wildcard_at_subscription(role: dict) -> bool:
    actions = [a for perm in field(role, "permissions") or [] for a in (perm.get("actions") or [])]
    scopes = field(role, "assignableScopes") or []
    return "*" in actions and any(SUB_SCOPE.match(s) for s in scopes)


def main() -> None:
    label = sys.argv[1] if len(sys.argv) > 1 else "lab-ext-v1"
    with (ROOT / "groundtruth" / "register_ext.csv").open(newline="", encoding="utf-8") as f:
        register = list(csv.DictReader(f))
    types = {r["account"]: r["object_type"] for r in register}
    nsgs = {n["name"]: n for n in az("network", "nsg", "list", "-g", RG)}
    roles = {field(r, "roleName"): r for r in az("role", "definition", "list", "--custom-role-only", "true")}
    assignments = az("role", "assignment", "list", "--all")

    lines: list[str] = []
    problems = 0
    actual: dict[tuple[str, str], bool] = {}
    for name in sorted(types):
        if types[name] == "nsg":
            nsg = nsgs.get(name)
            if nsg is None:
                problems += 1
                lines.append(f"MISSING  NSG {name}")
                continue
            actual[(name, "internetInboundRdp")] = exposes(nsg, 3389)
            actual[(name, "internetInboundSsh")] = exposes(nsg, 22)
            attached = len(field(nsg, "subnets") or []) + len(field(nsg, "networkInterfaces") or [])
            if attached:
                problems += 1
                lines.append(f"INVARIANT FAIL  {name}: attached to {attached} subnet(s)/NIC(s)")
        else:
            role = roles.get(name)
            if role is None:
                problems += 1
                lines.append(f"MISSING  role {name}")
                continue
            actual[(name, "wildcardActionsAtSubscription")] = wildcard_at_subscription(role)
            guid = str(role.get("name", "")).lower()
            assigned = [a for a in assignments if str(field(a, "roleDefinitionId")).lower().endswith(guid)]
            if assigned:
                problems += 1
                lines.append(f"INVARIANT FAIL  {name}: {len(assigned)} role assignment(s)")

    other_nsgs = len(set(nsgs) - set(types))
    other_roles = len(set(roles) - set(types))
    lines.append(f"INFO: other NSGs in resource group: {other_nsgs}; other custom roles in subscription: {other_roles}")
    for row in register:
        value = actual.get((row["account"], row["property_checked"]))
        observed = "missing" if value is None else ("true" if value else "false")
        ok = observed == row["expected_value"]
        problems += 0 if ok else 1
        lines.append(f"{'OK  ' if ok else 'FAIL'}  {row['account']:<22} {row['rule_id']:<4} "
                     f"{row['property_checked']:<30} expected={row['expected_value']:<5} actual={observed:<7} "
                     f"({row['expected_state']})")

    today = datetime.now(UTC).date()
    summary = (f"{len(register)} register rows checked; {problems} problem(s). "
               f"Resource group: {RG} + subscription custom roles. Date (UTC): {today}")
    report = "\n".join([summary, "", *lines]) + "\n"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"{today}_{label}_verification.txt"
    out.write_text(report, encoding="utf-8")
    print(report)
    print(f"Report written to {out.relative_to(ROOT)}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
