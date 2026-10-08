"""Verify deployed lab accounts against a register using the Azure CLI.

Deliberately independent of the project's scanner (src/azprio, Azure SDK):
reads Azure state through `az` and checks every (account, rule) pair in the
given register, plus design invariants not captured by the register. Accounts
deployed in the resource group but absent from the register are reported as
INFO (several registers share one resource group). Writes a dated report to
results/verification/. Exits non-zero on any problem.

Usage: python tools/verify_lab.py [register.csv] [label]
Defaults: groundtruth/register.csv, lab-v1
"""

import csv
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "results" / "verification"
RG = "rg-misconfig-lab"


def az(*args: str):
    """Run an az command and return parsed JSON output."""
    result = subprocess.run(["az", *args, "-o", "json"], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def norm(value) -> str:
    """Normalise CLI values to the register's string form."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    return str(value)


def main() -> None:
    register_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "groundtruth" / "register.csv"
    label = sys.argv[2] if len(sys.argv) > 2 else "lab-v1"
    lines: list[str] = []
    problems = 0

    deployed = {(a.get("tags") or {}).get("logicalName"): a for a in az("storage", "account", "list", "-g", RG)}
    with register_path.open(newline="", encoding="utf-8") as f:
        register = list(csv.DictReader(f))
    expected_accounts = {r["account"] for r in register}

    missing = expected_accounts - set(deployed)
    if missing:
        problems += 1
        lines.append(f"MISSING ACCOUNTS: {sorted(missing)}")
    extra = sorted(a for a in set(deployed) - expected_accounts if a)
    if extra:
        lines.append(f"INFO: deployed accounts outside this register: {extra}")

    public = {r["account"] for r in register if r["property_checked"] == "publicNetworkAccess"
              and r["expected_value"] == "Enabled"}

    state: dict[str, dict[str, object]] = {}
    for logical in sorted(expected_accounts & set(deployed)):
        acct = deployed[logical]
        blob = az("storage", "account", "blob-service-properties", "show", "-g", RG, "-n", acct["name"])
        containers = az("storage", "container-rm", "list", "-g", RG, "--storage-account", acct["name"])
        delete_policy = blob.get("deleteRetentionPolicy") or {}
        state[logical] = {
            "allowBlobPublicAccess": acct.get("allowBlobPublicAccess"),
            "publicNetworkAccess": acct.get("publicNetworkAccess"),
            "allowSharedKeyAccess": acct.get("allowSharedKeyAccess"),
            "supportsHttpsTrafficOnly": acct.get("enableHttpsTrafficOnly"),  # CLI alias
            "minimumTlsVersion": acct.get("minimumTlsVersion"),
            "allowCrossTenantReplication": acct.get("allowCrossTenantReplication"),
            "deleteRetentionPolicy.enabled": delete_policy.get("enabled"),
        }

        # Design invariants beyond the register.
        acl = (acct.get("networkRuleSet") or {}).get("defaultAction")
        want_acl = "Allow" if logical in public else "Deny"
        checks = [
            (len(containers) == 1, f"{logical}: expected 1 container, found {len(containers)}"),
            (acl == want_acl, f"{logical}: networkRuleSet.defaultAction={acl}, expected {want_acl}"),
            (
                not delete_policy.get("enabled") or delete_policy.get("days") is not None,
                f"{logical}: blob soft delete enabled but retention days not set",
            ),
        ]
        for ok, message in checks:
            if not ok:
                problems += 1
                lines.append(f"INVARIANT FAIL  {message}")

    for row in register:
        actual = norm(state.get(row["account"], {}).get(row["property_checked"]))
        ok = actual == row["expected_value"]
        problems += 0 if ok else 1
        lines.append(
            f"{'OK  ' if ok else 'FAIL'}  {row['account']:<12} {row['rule_id']:<8} "
            f"{row['property_checked']:<30} expected={row['expected_value']:<9} actual={actual:<9} "
            f"({row['expected_state']})"
        )

    today = datetime.now(UTC).date()
    summary = (f"{len(register)} register rows checked; {problems} problem(s). "
               f"Resource group: {RG}. Date (UTC): {today}")
    report = "\n".join([summary, "", *lines]) + "\n"
    out_file = OUT_DIR / f"{today}_{label}_verification.txt"
    out_file.write_text(report, encoding="utf-8")
    print(report)
    print(f"Report written to {out_file.relative_to(ROOT)}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
