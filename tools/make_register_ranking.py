"""Generate the ranking-set register and dominance pairs.

Inputs: groundtruth/rules.csv (active rules), groundtruth/register.csv (v1 detection
set, unchanged) and groundtruth/accounts_ranking.csv (combined-defect accounts).
Outputs:
- groundtruth/register_ranking.csv: one row per (combined account, active rule).
- groundtruth/dominance_pairs.csv: for the same rule r, finding (A, r) dominates
  (B, r) when A's defect set strictly contains B's (monotonicity assumption:
  adding a weakness never lowers the risk of existing findings). Derived
  mechanically over v1 and combined accounts; no hand-picked pairs.
"""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GT = ROOT / "groundtruth"


def read(name: str) -> list[dict]:
    with (GT / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write(name: str, rows: list[dict]) -> None:
    with (GT / name).open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def require(ok: bool, message: str) -> None:
    if not ok:
        sys.exit(f"Invariant failed: {message}")


def main() -> None:
    rules = [r for r in read("rules.csv") if r["status"] == "active"]
    rule_ids = {r["rule_id"] for r in rules}
    combined = {a["account"]: set(a["seeded_rules"].split(";")) for a in read("accounts_ranking.csv")}
    v1 = read("register.csv")
    v1_accounts = {r["account"] for r in v1}

    require(not combined.keys() & v1_accounts, "combined account names must not reuse v1 names")
    for acct, defects in combined.items():
        require(defects <= rule_ids, f"{acct} references unknown rules {defects - rule_ids}")
        require(len(defects) >= 2, f"{acct} must combine at least two defects")

    rows = []
    for acct, defects in combined.items():
        for rule in rules:
            seeded = rule["rule_id"] in defects
            rows.append(
                {
                    "account": acct,
                    "rule_id": rule["rule_id"],
                    "property_checked": rule["property_checked"],
                    "expected_value": rule["seeded_value"] if seeded else rule["compliant_value"],
                    "expected_state": "non_compliant" if seeded else "compliant",
                }
            )
    write("register_ranking.csv", rows)

    defects_by_account = {a: set() for a in v1_accounts}
    for r in v1:
        if r["expected_state"] == "non_compliant":
            defects_by_account[r["account"]].add(r["rule_id"])
    defects_by_account.update(combined)

    pairs = []
    for rule_id in sorted(rule_ids):
        holders = sorted(a for a, d in defects_by_account.items() if rule_id in d)
        for a in holders:
            for b in holders:
                if defects_by_account[a] > defects_by_account[b]:
                    pairs.append({"rule_id": rule_id, "dominant": a, "dominated": b,
                                  "dominant_defects": ";".join(sorted(defects_by_account[a])),
                                  "dominated_defects": ";".join(sorted(defects_by_account[b]))})
    require(len(pairs) > 0, "no dominance pairs derived")
    write("dominance_pairs.csv", pairs)

    seeded = sum(r["expected_state"] == "non_compliant" for r in rows)
    print(f"register_ranking: {len(combined)} accounts x {len(rules)} rules = {len(rows)} rows; {seeded} seeded")
    print(f"dominance_pairs: {len(pairs)}")
    for p in pairs:
        sets = f"({p['dominant_defects']} vs {p['dominated_defects']})"
        print(f"  {p['rule_id']:<8} {p['dominant']:<10} > {p['dominated']:<11} {sets}")


if __name__ == "__main__":
    main()
