"""Scenario analysis for the contextual factors (decision D097) on the frozen combined snapshot.

Overlays add context fields to copies of the snapshot; nothing is collected from Azure.
Writes results/scenarios/context_scenarios.csv and context_scenarios_check.txt.
"""

import copy
import csv
import json
from pathlib import Path

from azprio.evaluate import evaluate
from azprio.rules_ext import evaluate_ext
from azprio.scoring import combine, competition_ranks, score_ext, score_findings

RUN = "results/combined/20261025T155533Z_azprio"
OUT = Path("results/scenarios")
SCENARIOS = {
    "C0": ("none", None, None, {}),
    "C1": ("stnohttps tagged production + confidential", "storage", "stnohttps",
           {"tags": {"environment": "production", "dataClassification": "confidential"}}),
    "C2": ("nsg-ssh attached", "ext", "nsg-ssh", {"attached": 1}),
    "C3": ("lab-role-wildcard assigned", "ext", "lab-role-wildcard", {"assigned": 1}),
}
EXPECTED = {"C1": ("stnohttps", "9.3.4", 2, 4.5), "C2": ("nsg-ssh", "7.2", 6, 12),
            "C3": ("lab-role-wildcard", "5.4", 3, 6)}


def items(path: str) -> list[dict]:
    d = json.loads(Path(path).read_text())
    if isinstance(d, list):
        return d
    return next(v for v in d.values() if isinstance(v, list))


def rank(accounts: list[dict], objects: list[dict]) -> list:
    return combine(score_findings(evaluate(accounts), accounts),
                   score_ext(evaluate_ext(objects), objects=objects))


def main() -> None:
    accounts0, objects0 = items(f"{RUN}_snapshot.json"), items(f"{RUN}_ext_snapshot.json")
    frozen = [(float(r["score"]), r["account"], r["rule_id"], r["reason"])
              for r in csv.DictReader(open(f"{RUN}_ranked.csv"))]
    rows, results, base = [], {}, None
    for sid, (label, kind, target, overlay) in SCENARIOS.items():
        accounts, objects = copy.deepcopy(accounts0), copy.deepcopy(objects0)
        pool = accounts if kind == "storage" else objects
        for o in pool if kind else []:
            if o["logical_name"] == target:
                o.update(overlay)
                break
        else:
            assert not kind, f"{target} not found"
        ranked = rank(accounts, objects)
        scores = {(s.account, s.rule_id): s.score for s in ranked}
        results[sid] = (ranked, scores)
        if sid == "C0":
            base = scores
        for r, s in zip(competition_ranks([s.score for s in ranked]), ranked):
            rows.append({"scenario": sid, "overlay": label, "rank": r, "score": f"{s.score:g}",
                         "account": s.account, "rule_id": s.rule_id, "reason": s.rationale})
    with open(OUT / "context_scenarios.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    lines = []
    c0 = [(float(s.score), s.account, s.rule_id, s.rationale) for s in results["C0"][0]]
    lines.append(f"C0 identical to frozen ranked list ({len(frozen)} rows): {'PASS' if c0 == frozen else 'FAIL'}")
    c4 = True
    for sid, (acc, rule, before, after) in EXPECTED.items():
        scores = results[sid][1]
        ok = base[(acc, rule)] == before and scores[(acc, rule)] == after
        lines.append(f"{sid} {acc} {rule}: {base[(acc, rule)]:g} -> {scores[(acc, rule)]:g} "
                     f"(predicted {before:g} -> {after:g}): {'PASS' if ok else 'FAIL'}")
        others = {k: v for k, v in scores.items() if k != (acc, rule)}
        c4 &= others == {k: v for k, v in base.items() if k != (acc, rule)}
        pos = [i for i, s in enumerate(results[sid][0], 1) if (s.account, s.rule_id) == (acc, rule)][0]
        pos0 = [i for i, s in enumerate(results["C0"][0], 1) if (s.account, s.rule_id) == (acc, rule)][0]
        lines.append(f"   list position {pos0} -> {pos} of {len(scores)}")
    lines.append(f"C4 every other row keeps its score in C1-C3: {'PASS' if c4 else 'FAIL'}")
    (OUT / "context_scenarios_check.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
