"""Verify the deployed lab against groundtruth/register.csv using the Azure CLI.

Deliberately independent of the project's scanner (src/azprio, Azure SDK):
reads Azure state through `az` and checks every (account, rule) pair in the
register, plus design invariants not captured by the register. Writes a dated
report to results/verification/. Exits non-zero on any mismatch.
"""

import csv
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "groundtruth" / "register.csv"
OUT_DIR = ROOT / "results" / "verification"
RG = "rg-misconfig-lab"
PUBLIC_ACCOUNT = "stpubnet"


def az(*args: str):
    """Run an az command and return parsed JSON output."""
    result = subprocess.run(
        ["az", *args, "-o", "json"], check=True, capture_output=True, text=True
    )
    return json.loads(result.stdout)


def norm(value) -> str:
    """Normalise CLI values to the register's string form."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    return str(value)


def main() -> None:
    lines: list[str] = []
    problems = 0

    deployed = {
        (a.get("tags") or {}).get("logicalName"): a
        for a in az("storage", "account", "list", "-g", RG)
    }

    with REGISTER.open(newline="", encoding="utf-8") as f:
        register = list(csv.DictReader(f))
    expected_accounts = {r["account"] for r in register}

    if set(deployed) != expected_accounts:
        problems += 1
        lines.append(f"ACCOUNT SET MISMATCH: deployed={sorted(deployed)} register={sorted(expected_accounts)}")

    state: dict[str, dict[str, object]] = {}
    for logical, acct in sorted(deployed.items()):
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
        want_acl = "Allow" if logical == PUBLIC_ACCOUNT else "Deny"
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

    today = datetime.now(timezone.utc).date()
    summary = f"{len(register)} register rows checked; {problems} problem(s). Resource group: {RG}. Date (UTC): {today}"
    report = "\n".join([summary, "", *lines]) + "\n"
    out_file = OUT_DIR / f"{today}_lab-v1_verification.txt"
    out_file.write_text(report, encoding="utf-8")
    print(report)
    print(f"Report written to {out_file.relative_to(ROOT)}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
