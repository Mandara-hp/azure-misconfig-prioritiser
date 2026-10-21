"""Score a normalised findings file against the frozen register and a rule mapping.

Implements evaluation/protocol.md (tag evaluation-protocol-v1):
- a pair is flagged iff a check mapped to that rule reports FAIL for that account;
- mapped checks with no result for an account count as not flagged and are listed;
- FAILs from unmapped checks are out of scope (never FP);
- out-of-scope FAILs on a seeded account whose check PASSes on stclean are labelled
  adjacent (operational proxy for "caused by the seeded defect").

Usage: python tools/score.py <normalized.csv> <mapping.csv> <mapping key column>
         [--register CSV] [--protocol LABEL] [--rules 5.4,...]
Defaults reproduce the storage evaluation (register.csv, evaluation-protocol-v1, all rules).
"""

import argparse
import csv
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "groundtruth" / "register.csv"
CLEAN = "stclean"


def read(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def ratio(n: int, d: int) -> str:
    return f"{n}/{d} = {n / d:.1%}" if d else f"{n}/0 = n/a"


def main() -> None:
    p = argparse.ArgumentParser(description="Score normalised findings against a frozen register.")
    p.add_argument("normalized", type=Path)
    p.add_argument("mapping", type=Path)
    p.add_argument("key")
    p.add_argument("--register", type=Path, default=REGISTER)
    p.add_argument("--protocol", default="evaluation-protocol-v1")
    p.add_argument("--rules", default="", help="comma-separated rule IDs to score (default: all)")
    a = p.parse_args()
    norm_path, map_path, key = a.normalized, a.mapping, a.key
    rules = {x.strip() for x in a.rules.split(",") if x.strip()}
    register = [r for r in read(a.register) if not rules or r["rule_id"] in rules]
    findings, mapping = read(norm_path), read(map_path)
    tag = f" | protocol {a.protocol}" + (f" | rules {','.join(sorted(rules))}" if rules else "")

    rule_checks: dict[str, set[str]] = defaultdict(set)
    for m in mapping:
        if m.get(key):
            rule_checks[m["rule_id"]].add(m[key])
    mapped = set().union(*rule_checks.values())

    status: dict[tuple[str, str], set[str]] = defaultdict(set)
    for f in findings:
        status[(f["check_id"], f["account"])].add(f["status"])
    seeded = {r["account"] for r in register if r["expected_state"] == "non_compliant"}
    in_register = {r["account"] for r in register}

    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    pairs, not_evaluated, not_covered = [], [], []
    for r in register:
        checks = rule_checks.get(r["rule_id"], set())
        results = set().union(*(status.get((c, r["account"]), set()) for c in checks))
        if not checks:
            not_covered.append(f"{r['account']} {r['rule_id']}")
        elif not results:
            not_evaluated.append(f"{r['account']} {r['rule_id']}")
        flagged = "FAIL" in results
        bad = r["expected_state"] == "non_compliant"
        cls = ("TP" if flagged else "FN") if bad else ("FP" if flagged else "TN")
        counts[cls] += 1
        pairs.append(
            {
                "account": r["account"],
                "rule_id": r["rule_id"],
                "expected_state": r["expected_state"],
                "mapped_checks": ";".join(sorted(checks)) or "NONE",
                "tool_results": ";".join(sorted(results)) or "-",
                "classification": cls,
            }
        )

    out_of_scope: dict[str, list[str]] = defaultdict(list)
    for (check, account), sts in status.items():
        if check not in mapped and "FAIL" in sts and account in in_register:
            out_of_scope[check].append(account)

    tp, fp, fn, tn = counts["TP"], counts["FP"], counts["FN"], counts["TN"]
    stem = norm_path.stem.replace("_normalized", "")
    fn_lines = [
        f"  {p['account']} {p['rule_id']} via {p['mapped_checks']} -> {p['tool_results']}"
        for p in pairs
        if p["classification"] == "FN"
    ]
    fp_lines = [
        f"  {p['account']} {p['rule_id']} via {p['mapped_checks']}"
        for p in pairs
        if p["classification"] == "FP"
    ]
    lines = [
        f"Score: {stem} | mapping {map_path.name} (key: {key}){tag}",
        f"TP={tp} FP={fp} FN={fn} TN={tn} (total {sum(counts.values())})",
        f"precision {ratio(tp, tp + fp)} | recall {ratio(tp, tp + fn)} | false-positive rate {ratio(fp, fp + tn)}",
        "",
        "Missed seeded pairs (FN):",
        *fn_lines,
        "False positives (FP):",
        *(fp_lines or ["  none"]),
        f"Rules with no mapped check (not covered): {len(not_covered)} pairs",
        f"Mapped but no result (not evaluated): {', '.join(not_evaluated) or 'none'}",
        "",
        "Out-of-scope FAILs (not scored): check -> accounts failing",
    ]
    for check in sorted(out_of_scope):
        accts = sorted(out_of_scope[check])
        clean_status = status.get((check, CLEAN), set())
        adjacent = [a for a in accts if a in seeded and "FAIL" not in clean_status and clean_status]
        tag = f"  [ADJACENT: {', '.join(adjacent)}]" if adjacent else ""
        lines.append(f"  {check}: {len(accts)}/{len(in_register)}{tag}")

    report = "\n".join(lines) + "\n"
    (norm_path.parent / f"{stem}_score.txt").write_text(report, encoding="utf-8")
    with (norm_path.parent / f"{stem}_scored_pairs.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(pairs[0]))
        writer.writeheader()
        writer.writerows(pairs)
    print(report)


if __name__ == "__main__":
    main()
