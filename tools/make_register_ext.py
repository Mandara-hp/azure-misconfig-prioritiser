"""Generate the extension register (network + IAM) from rules_ext.csv and objects_ext.csv.

One row per (object, active rule of the object's type). expected_value "true" means the CIS
condition holds (non-compliant). The object column is named "account" so that tools/score.py
can read this register unchanged; here it holds NSG and custom-role names.
Invariants: unique names not reused from the storage sets; seeded rules exist and match the
object type; every active rule has at least one seeded and one compliant object.
"""

import csv
import sys
from collections import defaultdict
from pathlib import Path

GT = Path(__file__).resolve().parent.parent / "groundtruth"


def read(name: str) -> list[dict]:
    with (GT / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def require(ok: bool, message: str) -> None:
    if not ok:
        sys.exit(f"Invariant failed: {message}")


def main() -> None:
    rules = [r for r in read("rules_ext.csv") if r["status"] == "active"]
    by_type: dict[str, list[dict]] = defaultdict(list)
    for r in rules:
        by_type[r["object_type"]].append(r)
    objects = read("objects_ext.csv")
    names = [o["object"] for o in objects]
    storage = {r["account"] for r in read("register.csv") + read("register_ranking.csv")}
    require(len(names) == len(set(names)), "duplicate object names")
    require(not set(names) & storage, "object names must not reuse storage account names")

    rows = []
    for o in objects:
        seeded = {s for s in o["seeded_rules"].split(";") if s}
        valid = {r["rule_id"] for r in by_type[o["object_type"]]}
        require(seeded <= valid, f"{o['object']}: {sorted(seeded - valid)} not active for {o['object_type']}")
        for r in by_type[o["object_type"]]:
            bad = r["rule_id"] in seeded
            rows.append({
                "account": o["object"],
                "object_type": o["object_type"],
                "rule_id": r["rule_id"],
                "property_checked": r["property_checked"],
                "expected_value": "true" if bad else "false",
                "expected_state": "non_compliant" if bad else "compliant",
            })
    for r in rules:
        states = {row["expected_state"] for row in rows if row["rule_id"] == r["rule_id"]}
        require(states == {"compliant", "non_compliant"}, f"rule {r['rule_id']} needs seeded and compliant objects")

    with (GT / "register_ext.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    seeded_total = sum(row["expected_state"] == "non_compliant" for row in rows)
    print(f"register_ext: {len(objects)} objects, {len(rows)} rows, {seeded_total} seeded")
    for r in rules:
        sel = [row for row in rows if row["rule_id"] == r["rule_id"]]
        bad = [row["account"] for row in sel if row["expected_state"] == "non_compliant"]
        print(f"  {r['rule_id']:<4} {len(sel)} pairs, seeded on: {', '.join(bad)}")


if __name__ == "__main__":
    main()
