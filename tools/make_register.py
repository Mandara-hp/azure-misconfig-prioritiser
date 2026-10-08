"""Generate groundtruth/register.csv from groundtruth/rules.csv.

One row per (account, active rule). A pair is seeded (non_compliant) only
if the account is that rule's lab_account; every other pair is compliant.
The account set is the clean baseline plus each active rule's lab_account.
"""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "groundtruth" / "rules.csv"
REGISTER = ROOT / "groundtruth" / "register.csv"
CLEAN_ACCOUNT = "stclean"


def require(condition: bool, message: str) -> None:
    """Abort with a message if a design invariant does not hold."""
    if not condition:
        sys.exit(f"Invariant failed: {message}")


def main() -> None:
    with RULES.open(newline="", encoding="utf-8") as f:
        rules = [r for r in csv.DictReader(f) if r["status"] == "active"]

    accounts = [CLEAN_ACCOUNT] + [r["lab_account"] for r in rules]
    require(len(accounts) == len(set(accounts)), "each active rule needs a distinct lab account")

    rows = []
    for account in accounts:
        for rule in rules:
            seeded = account == rule["lab_account"]
            rows.append(
                {
                    "account": account,
                    "rule_id": rule["rule_id"],
                    "property_checked": rule["property_checked"],
                    "expected_value": rule["seeded_value"] if seeded else rule["compliant_value"],
                    "expected_state": "non_compliant" if seeded else "compliant",
                }
            )

    n_seeded = sum(r["expected_state"] == "non_compliant" for r in rows)
    require(len(rows) == len(accounts) * len(rules), "row count mismatch")
    require(n_seeded == len(rules), "expected exactly one seeded defect per active rule")
    for account in accounts:
        k = sum(r["account"] == account and r["expected_state"] == "non_compliant" for r in rows)
        expected = 0 if account == CLEAN_ACCOUNT else 1
        require(k == expected, f"{account} has {k} seeded defects, expected {expected}")

    with REGISTER.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    print(
        f"{len(accounts)} accounts x {len(rules)} rules = {len(rows)} rows; "
        f"{n_seeded} seeded, {len(rows) - n_seeded} compliant -> {REGISTER.relative_to(ROOT)}"
    )


if __name__ == "__main__":
    main()
