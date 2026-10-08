"""Normalise a Prowler JSON-OCSF output into the project's redacted findings schema.

Keeps only findings on resources in the lab resource group and writes
run_id, tool, check_id, account (logical name), status, severity, join_method.
No subscription or tenant identifiers are written; raw input stays in git-ignored raw/.

Usage: python tools/normalize_prowler.py raw/prowler/<file>.ocsf.json
"""

import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTERS = [ROOT / "groundtruth" / "register.csv", ROOT / "groundtruth" / "register_ranking.csv"]
OUT_DIR = ROOT / "results" / "prowler"
RG_MARKER = "/resourcegroups/rg-misconfig-lab/"
FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]


def logical_name(resource: dict, accounts: set[str]) -> tuple[str | None, str]:
    """Join on the logicalName tag if Prowler exposes it, else on longest name prefix."""
    for label in resource.get("labels") or []:
        key, _, value = str(label).partition(":")
        if key == "logicalName" and value in accounts:
            return value, "tag"
    name = resource.get("name") or ""
    matches = [a for a in accounts if name.startswith(a)]
    return (max(matches, key=len), "prefix") if matches else (None, "none")


def main() -> None:
    src = Path(sys.argv[1])
    run_id = src.name.split("_")[-1].split(".")[0]
    accounts: set[str] = set()
    for register in REGISTERS:
        with register.open(newline="", encoding="utf-8") as f:
            accounts |= {r["account"] for r in csv.DictReader(f)}

    data = json.loads(src.read_text(encoding="utf-8"))
    findings = data if isinstance(data, list) else data.get("findings", [])

    rows, skipped = [], 0
    for item in findings:
        resource = (item.get("resources") or [{}])[0]
        if RG_MARKER not in str(resource.get("uid", "")).lower():
            skipped += 1
            continue
        account, method = logical_name(resource, accounts)
        if account is None:
            sys.exit(f"Unmatched lab resource: {resource.get('name')}")
        rows.append(
            {
                "run_id": run_id,
                "tool": "prowler-5.44.0",
                "check_id": (item.get("metadata") or {}).get("event_code"),
                "account": account,
                "status": item.get("status_code"),
                "severity": item.get("severity"),
                "join_method": method,
            }
        )

    rows.sort(key=lambda r: (r["check_id"] or "", r["account"]))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"{run_id}_prowler_normalized.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"kept {len(rows)} lab findings, skipped {skipped} non-lab")
    print("join methods:", dict(Counter(r["join_method"] for r in rows)))
    print("statuses:", dict(Counter(r["status"] for r in rows)))
    print("accounts:", len({r["account"] for r in rows}), "| checks:", len({r["check_id"] for r in rows}))
    print(f"written {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
