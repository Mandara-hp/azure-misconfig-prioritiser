"""Command-line entry point.

Usage: python -m azprio scan --subscription SUB_ID --resource-group RG --out DIR
Writes <run_id>_azprio_snapshot.json and <run_id>_azprio_normalized.csv (common
findings schema shared with the comparator normalisers). The subscription ID is
used for the API call only and is never written to disk.
"""

import argparse
import csv
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from azprio import __version__
from azprio.collect import collect_storage
from azprio.evaluate import evaluate
from azprio.scoring import score_findings

FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]


def scan(args: argparse.Namespace) -> None:
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    tool = f"azprio-{__version__}"
    snapshot = collect_storage(args.subscription, args.resource_group)
    findings = evaluate(snapshot)
    join = {a["logical_name"]: a["join_method"] for a in snapshot}
    scored = {(s.account, s.rule_id): s.score for s in score_findings(findings, snapshot)}

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    snap_file = out / f"{run_id}_azprio_snapshot.json"
    snap_file.write_text(
        json.dumps({"run_id": run_id, "tool": tool, "resource_group": args.resource_group, "accounts": snapshot},
                   indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    norm_file = out / f"{run_id}_azprio_normalized.csv"
    with norm_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for fd in findings:
            writer.writerow({"run_id": run_id, "tool": tool, "check_id": fd.rule_id, "account": fd.account,
                             "status": fd.status, "severity": scored.get((fd.account, fd.rule_id), ""),
                             "join_method": join[fd.account]})

    counts = dict(Counter(f.status for f in findings))
    print(f"run {run_id}: {len(snapshot)} accounts, {len(findings)} findings, statuses {counts}")
    print(f"wrote {snap_file} and {norm_file}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="azprio")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="collect and evaluate storage accounts in a resource group")
    p_scan.add_argument("--subscription", required=True)
    p_scan.add_argument("--resource-group", required=True)
    p_scan.add_argument("--out", default="results/azprio")
    p_scan.set_defaults(func=scan)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
