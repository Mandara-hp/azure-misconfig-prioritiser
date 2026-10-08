"""Ranking evaluation implementing evaluation/ranking_protocol.md (tag ranking-protocol-v1).

Rankers: azprio (risk score), Prowler (severity), Defender (severity, optional) and the
baselines (flat list, defect count). Metrics: dominance concordance and effort to cover the
priority set. Sensitivity: azprio effort under 1000 random weight sets (seed 2026).

Usage:
  python tools/rank_eval.py AZPRIO_NORMALIZED AZPRIO_SNAPSHOT PROWLER_NORMALIZED [DEFENDER_NORMALIZED]
"""

import csv
import json
import random
import statistics
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from azprio.evaluate import evaluate
from azprio.scoring import WEIGHTS, Weight, score_findings

ROOT = Path(__file__).resolve().parent.parent
GT = ROOT / "groundtruth"
EVAL = ROOT / "evaluation"
OUT_DIR = ROOT / "results" / "ranking"
SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1}
Item = tuple[str, str]


def read(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def ground_truth() -> tuple[set[Item], list[dict]]:
    """Priority set P (seeded findings on reachable accounts) and the dominance pairs."""
    rows = read(GT / "register.csv") + read(GT / "register_ranking.csv")
    reachable = {
        r["account"] for r in rows
        if r["property_checked"] == "publicNetworkAccess" and r["expected_value"] == "Enabled"
    }
    priority = {
        (r["account"], r["rule_id"]) for r in rows
        if r["expected_state"] == "non_compliant" and r["account"] in reachable
    }
    return priority, read(GT / "dominance_pairs.csv")


def tool_items(norm: Path, mapping: Path, key: str, numeric: bool) -> dict[Item, float]:
    """A tool's full FAIL list. Mapped checks become (account, rule); others (account, other:check)."""
    check_rules: dict[str, set[str]] = {}
    for m in read(mapping):
        if m.get(key):
            check_rules.setdefault(m[key], set()).add(m["rule_id"])
    items: dict[Item, float] = {}
    for r in read(norm):
        if r["status"] != "FAIL":
            continue
        k = float(r["severity"]) if numeric else float(SEVERITY.get(r["severity"].lower(), 0))
        for target in check_rules.get(r["check_id"], {f"other:{r['check_id']}"}):
            ident = (r["account"], target)
            items[ident] = max(k, items.get(ident, k))
    return items


def concordance(items: dict[Item, float], pairs: list[dict]) -> tuple[float, list[str]]:
    total, notes = 0.0, []
    for p in pairs:
        a = items.get((p["dominant"], p["rule_id"]))
        b = items.get((p["dominated"], p["rule_id"]))
        if a is None:
            s = 0.0
        elif b is None or a > b:
            s = 1.0
        elif a == b:
            s = 0.5
        else:
            s = 0.0
        total += s
        notes.append(f"{p['rule_id']:<8} {p['dominant']} > {p['dominated']}: {a} vs {b} -> {s}")
    return total / len(pairs), notes


def effort(items: dict[Item, float], priority: set[Item]) -> tuple[float | None, int]:
    """Expected position of the last priority item with ties read in random order."""
    covered = sum(p in items for p in priority)
    result, start = None, 0
    for key in sorted(set(items.values()), reverse=True):
        block = [i for i, k in items.items() if k == key]
        n, k = len(block), sum(i in priority for i in block)
        if k:
            result = start + k * (n + 1) / (k + 1)
        start += n
    return result, covered


def sensitivity(snapshot: Path, priority: set[Item]) -> list[float]:
    accounts = json.loads(snapshot.read_text(encoding="utf-8"))["accounts"]
    findings = evaluate(accounts)
    rng = random.Random(2026)
    efforts = []
    for _ in range(1000):
        weights = {
            r: Weight(rng.uniform(0.1, 10), rng.uniform(0.1, 10), w.network_dependent)
            for r, w in WEIGHTS.items()
        }
        scored = score_findings(findings, accounts, weights, rng.uniform(1.01, 5))
        efforts.append(effort({(s.account, s.rule_id): s.score for s in scored}, priority)[0])
    return efforts


def main() -> None:
    az_norm, az_snap, pr_norm = (Path(a) for a in sys.argv[1:4])
    df_norm = Path(sys.argv[4]) if len(sys.argv) > 4 else None
    priority, pairs = ground_truth()

    azprio = tool_items(az_norm, EVAL / "mapping_azprio.csv", "check_id", numeric=True)
    per_account = Counter(acct for acct, _ in azprio)
    rankers = {
        "azprio": azprio,
        "baseline_defect_count": {i: float(per_account[i[0]]) for i in azprio},
        "baseline_flat": dict.fromkeys(azprio, 1.0),
        "prowler": tool_items(pr_norm, EVAL / "mapping_prowler.csv", "check_id", numeric=False),
    }
    if df_norm:
        rankers["defender"] = tool_items(df_norm, EVAL / "mapping_defender.csv", "recommendation", False)

    now = datetime.now(UTC)
    inputs = [az_norm.name, az_snap.name, pr_norm.name] + ([df_norm.name] if df_norm else [])
    lines = [
        f"Ranking evaluation | protocol ranking-protocol-v1 | generated (UTC) {now:%Y-%m-%d %H:%M}",
        f"Inputs: {', '.join(inputs)}",
        f"Priority set P ({len(priority)}): {sorted(priority)}",
        "",
    ]
    for name, items in rankers.items():
        c, notes = concordance(items, pairs)
        e, covered = effort(items, priority)
        state = "complete" if covered == len(priority) else "INCOMPLETE"
        e_txt = f"{e:.2f}" if e is not None else "n/a"
        lines.append(f"{name:<22} list={len(items):>3}  concordance={c:.3f}  effort={e_txt}  "
                     f"coverage={covered}/{len(priority)} ({state})")
        lines += [f"    {n}" for n in notes]

    eff = sensitivity(az_snap, priority)
    lines += ["", f"Sensitivity, azprio effort over 1000 random weight sets (seed 2026): "
                  f"median {statistics.median(eff):.2f}, min {min(eff):.2f}, max {max(eff):.2f}"]

    report = "\n".join(lines) + "\n"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"{now:%Y-%m-%d}_ranking_eval.txt"
    out.write_text(report, encoding="utf-8")
    print(report)
    print(f"written {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
