"""Command-line entry point.

Usage: python -m azprio scan --subscription SUB_ID --resource-group RG --out DIR [--storage-only]
Writes, per run:
  <run_id>_azprio_snapshot.json       minimal storage state (no subscription/tenant IDs)
  <run_id>_azprio_normalized.csv      storage findings in the common schema (risk score as rank key)
  <run_id>_azprio_ext_snapshot.json   minimal NSG and custom-role state (omitted with --storage-only)
  <run_id>_azprio_ext_normalized.csv  network/IAM findings in the common schema (omitted with --storage-only)
  <run_id>_azprio_ranked.csv          all FAIL findings in one list ranked by risk, with the reason for each score
and prints the ranked remediation list. The subscription ID is never written to disk.
Storage outputs are unchanged from 0.1.0; network/IAM weights are decision D091.
"""

import argparse
import csv
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from azprio import __version__
from azprio.collect import collect_storage
from azprio.collect_ext import collect_ext
from azprio.evaluate import evaluate
from azprio.rules import RULES
from azprio.rules_ext import RULES_EXT, evaluate_ext
from azprio.scoring import combine, competition_ranks, score_ext, score_findings

FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]
RANKED_FIELDS = ["rank", "score", "account", "rule_id", "title", "observed", "reachable", "reason"]
TITLES = {r.rule_id: r.title for r in (*RULES, *RULES_EXT)}


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def norm_rows(run_id: str, tool: str, findings: list, scores: dict, join: dict) -> list[dict]:
    return [
        {"run_id": run_id, "tool": tool, "check_id": f.rule_id, "account": f.account,
         "status": f.status, "severity": scores.get((f.account, f.rule_id), ""),
         "join_method": join[f.account]}
        for f in findings
    ]


def scan(args: argparse.Namespace) -> None:
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    tool = f"azprio-{__version__}"

    # Collect everything first, so that an ethics stop happens before any file is written.
    snapshot = collect_storage(args.subscription, args.resource_group)
    objects = [] if args.storage_only else collect_ext(args.subscription, args.resource_group)
    attached = [o["logical_name"] for o in objects if o.get("attached")]
    if attached:
        raise SystemExit(f"STOP: attached NSGs found (ethics invariant, D064): {attached}")

    findings = evaluate(snapshot)
    storage_ranked = score_findings(findings, snapshot)
    ext_findings = evaluate_ext(objects)
    ext_ranked = score_ext(ext_findings)
    ranked = combine(storage_ranked, ext_ranked)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"run_id": run_id, "tool": tool, "resource_group": args.resource_group}
    write_json(out / f"{run_id}_azprio_snapshot.json", {**meta, "accounts": snapshot})
    storage_scores = {(s.account, s.rule_id): s.score for s in storage_ranked}
    join = {a["logical_name"]: a["join_method"] for a in snapshot}
    write_csv(out / f"{run_id}_azprio_normalized.csv", FIELDS,
              norm_rows(run_id, tool, findings, storage_scores, join))
    if not args.storage_only:
        write_json(out / f"{run_id}_azprio_ext_snapshot.json", {**meta, "objects": objects})
        ext_scores = {(s.account, s.rule_id): s.score for s in ext_ranked}
        ext_join = {o["logical_name"]: "logical_name" for o in objects}
        write_csv(out / f"{run_id}_azprio_ext_normalized.csv", FIELDS,
                  norm_rows(run_id, tool, ext_findings, ext_scores, ext_join))
    print_and_write_ranked(out, run_id, ranked, (*findings, *ext_findings), len(snapshot), len(objects))


def print_and_write_ranked(out: Path, run_id: str, ranked: list, all_findings: tuple,
                           n_storage: int, n_objects: int) -> None:
    observed = {(f.account, f.rule_id): f.observed for f in all_findings}
    ranks = competition_ranks([s.score for s in ranked])
    rows = [
        {"rank": rank, "score": s.score, "account": s.account, "rule_id": s.rule_id,
         "title": TITLES[s.rule_id], "observed": observed[(s.account, s.rule_id)],
         "reachable": s.reachable, "reason": s.rationale}
        for rank, s in zip(ranks, ranked, strict=True)
    ]
    write_csv(out / f"{run_id}_azprio_ranked.csv", RANKED_FIELDS, rows)
    counts = dict(Counter(f.status for f in all_findings))
    print(f"run {run_id}: {n_storage} storage accounts, {n_objects} network/IAM objects, "
          f"{len(all_findings)} findings, statuses {counts}")
    print(f"\nRanked remediation list ({len(rows)} findings, highest risk first):")
    print(f"{'#':>3}  {'score':>5}  {'object':<18} {'rule':<8} {'requirement (not met)':<50} reason")
    for r in rows:
        reach = " (internet-reachable)" if r["reachable"] else ""
        print(f"{r['rank']:>3}  {r['score']:>5g}  {r['account']:<18} {r['rule_id']:<8} "
              f"{r['title']:<50} {r['reason']}{reach}")
    print(f"\nwrote {len(list(out.glob(run_id + '_*')))} files to {out}/")


def main() -> None:
    parser = argparse.ArgumentParser(prog="azprio")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="collect, evaluate and rank storage, NSG and custom-role findings")
    p_scan.add_argument("--subscription", required=True)
    p_scan.add_argument("--resource-group", required=True)
    p_scan.add_argument("--out", default="results/azprio")
    p_scan.add_argument("--storage-only", action="store_true", help="storage rules only (0.1.0 behaviour)")
    p_scan.set_defaults(func=scan)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
