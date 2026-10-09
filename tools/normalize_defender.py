"""Normalise a Defender for Cloud snapshot into the project's redacted findings schema.

Inputs (git-ignored raw/defender/, captured together):
  defender_assessments_<run>.json  from `az security assessment list`
  defender_metadata_<run>.json     from `az security assessment-metadata list`
Keeps storage-account assessments in the lab resource group. Status: Healthy -> PASS,
Unhealthy -> FAIL, any other code kept verbatim (never counted as a flag). Severity comes
from the catalogue entry with the same assessment key. No subscription/tenant IDs written.

Usage: python tools/normalize_defender.py raw/defender/defender_assessments_<run>.json
"""

import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GT = ROOT / "groundtruth"
OUT_DIR = ROOT / "results" / "defender"
RG_MARKER = "/resourcegroups/rg-misconfig-lab/"
FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]
STATUS = {"healthy": "PASS", "unhealthy": "FAIL"}


def field(obj: dict, name: str):
    """Read a field whether or not the CLI flattened 'properties'."""
    return obj.get(name, (obj.get("properties") or {}).get(name))


def main() -> None:
    src = Path(sys.argv[1])
    run_id = src.name.split("_")[-1].split(".")[0]
    meta_file = src.with_name(src.name.replace("assessments", "metadata"))
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    severity = {m["name"].lower(): field(m, "severity") for m in meta}

    accounts: set[str] = set()
    for name in ("register.csv", "register_ranking.csv"):
        with (GT / name).open(newline="", encoding="utf-8") as f:
            accounts |= {r["account"] for r in csv.DictReader(f)}

    rows = []
    for a in json.loads(src.read_text(encoding="utf-8")):
        rid = a["id"].lower()
        if RG_MARKER not in rid or "/storageaccounts/" not in rid:
            continue
        deployed = rid.split("/storageaccounts/")[1].split("/")[0]
        matches = [acct for acct in accounts if deployed.startswith(acct)]
        if not matches:
            sys.exit(f"Unmatched lab resource: {deployed}")
        code = str((field(a, "status") or {}).get("code") or "unknown")
        rows.append({
            "run_id": run_id,
            "tool": "defender-free-mcsb-57.60.0",
            "check_id": field(a, "displayName"),
            "account": max(matches, key=len),
            "status": STATUS.get(code.lower(), code),
            "severity": severity.get(a["name"].lower(), ""),
            "join_method": "prefix",
        })

    rows.sort(key=lambda r: (r["check_id"] or "", r["account"]))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"{run_id}_defender_normalized.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"kept {len(rows)} lab assessments | accounts {len({r['account'] for r in rows})}")
    print("statuses:", dict(Counter(r["status"] for r in rows)))
    print("recommendations:", dict(Counter(r["check_id"] for r in rows)))
    print(f"written {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
