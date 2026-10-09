"""Command-line entry point.

Usage: python -m azprio scan --subscription SUB_ID --resource-group RG --out DIR
Writes, per run:
  <run_id>_azprio_snapshot.json   minimal collected state (no subscription/tenant IDs)
  <run_id>_azprio_normalized.csv  all findings in the common schema (risk score as rank key)
  <run_id>_azprio_ranked.csv      FAIL findings ranked by risk, with the reason for each score
and prints the ranked remediation list. The subscription ID is never written to disk.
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
from azprio.rules import RULES
from azprio.scoring import competition_ranks, score_findings

FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]
RANKED_FIELDS = ["rank", "score", "account", "rule_id", "title", "observed", "reachable", "reason"]
TITLES = {r.rule_id: r.title for r in RULES}


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def scan(args: argparse.Namespace) -> None:
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    tool = f"azprio-{__version__}"
    snapshot = collect_storage(args.subscription, args.resource_group)
    findings = evaluate(snapshot)
    ranked = score_findings(findings, snapshot)
    scores = {(s.account, s.rule_id): s.score for s in ranked}
    observed = {(f.account, f.rule_id): f.observed for f in findings}
    join = {a["logical_name"]: a["join_method"] for a in snapshot}

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    payload = {"run_id": run_id, "tool": tool, "resource_group": args.resource_group, "accounts": snapshot}
    snap_file = out / f"{run_id}_azprio_snapshot.json"
    snap_file.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    norm_rows = [
        {"run_id": run_id, "tool": tool, "check_id": f.rule_id, "account": f.account,
         "status": f.status, "severity": scores.get((f.account, f.rule_id), ""),
         "join_method": join[f.account]}
        for f in findings
    ]
    write_csv(out / f"{run_id}_azprio_normalized.csv", FIELDS, norm_rows)

    ranks = competition_ranks([s.score for s in ranked])
    ranked_rows = [
        {"rank": rank, "score": s.score, "account": s.account, "rule_id": s.rule_id,
         "title": TITLES[s.rule_id], "observed": observed[(s.account, s.rule_id)],
         "reachable": s.reachable, "reason": s.rationale}
        for rank, s in zip(ranks, ranked, strict=True)
    ]
    write_csv(out / f"{run_id}_azprio_ranked.csv", RANKED_FIELDS, ranked_rows)

    counts = dict(Counter(f.status for f in findings))
    print(f"run {run_id}: {len(snapshot)} accounts, {len(findings)} findings, statuses {counts}")
    print(f"\nRanked remediation list ({len(ranked)} findings, highest risk first):")
    print(f"{'#':>3}  {'score':>5}  {'account':<12} {'rule':<8} {'requirement (not met)':<50} reason")
    for row in ranked_rows:
        reach = " (internet-reachable)" if row["reachable"] else ""
        print(f"{row['rank']:>3}  {row['score']:>5g}  {row['account']:<12} {row['rule_id']:<8} "
              f"{row['title']:<50} {row['reason']}{reach}")
    print(f"\nwrote {out}/{run_id}_azprio_{{snapshot.json, normalized.csv, ranked.csv}}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="azprio")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="collect, evaluate and rank storage accounts in a resource group")
    p_scan.add_argument("--subscription", required=True)
    p_scan.add_argument("--resource-group", required=True)
    p_scan.add_argument("--out", default="results/azprio")
    p_scan.set_defaults(func=scan)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
