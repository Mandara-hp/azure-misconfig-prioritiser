"""Generate report figures from the frozen results (tag results-v1). No Azure access.

Writes to figures/ (PNG, 200 dpi):
  fig_detection.png    recall and precision per tool (56 pairs, evaluation-protocol-v1)
  fig_noise.png        FAIL findings per tool on the 8-account lab: seeded defects found vs other
  fig_ranking.png      dominance concordance and effort per ranker (ranking-protocol-v1)
  fig_sensitivity.png  azprio effort over 1000 random weight sets (seed 2026) with reference lines
Numbers are recomputed with the same functions as tools/rank_eval.py and printed for checking.
"""

import csv
import importlib.util
from collections import Counter
from pathlib import Path

from matplotlib.figure import Figure

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "figures"
R = ROOT / "results"
DETECTION = {
    "azprio": R / "azprio/20261008T153836Z_azprio_scored_pairs.csv",
    "Prowler 5.44.0": R / "prowler/20261008T133942Z_prowler_scored_pairs.csv",
    "Defender (free)": R / "defender/20261009T115220Z_defender_scored_pairs.csv",
}
NOISE = {
    "azprio": R / "azprio/20261008T153836Z_azprio_normalized.csv",
    "Prowler 5.44.0": R / "prowler/20261008T133942Z_prowler_normalized.csv",
    "Defender (free)": R / "defender/20261009T115220Z_defender_normalized.csv",
}
AZ_NORM = R / "azprio/20261008T164327Z_azprio_normalized.csv"
AZ_SNAP = R / "azprio/20261008T164327Z_azprio_snapshot.json"
PR_NORM = R / "prowler/20261008T164334Z_prowler_normalized.csv"
DF_NORM = R / "defender/20261009T115220Z_defender_normalized.csv"


def read(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_rank_eval():
    spec = importlib.util.spec_from_file_location("rank_eval", ROOT / "tools" / "rank_eval.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def label_bars(ax, bars, labels) -> None:
    for bar, text in zip(bars, labels, strict=True):
        ax.annotate(text, (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    ha="center", va="bottom", fontsize=8, xytext=(0, 2), textcoords="offset points")


def fig_detection() -> None:
    names, recall, precision, rl, pl = [], [], [], [], []
    for name, path in DETECTION.items():
        c = Counter(r["classification"] for r in read(path))
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        names.append(name)
        recall.append(tp / (tp + fn))
        precision.append(tp / (tp + fp) if tp + fp else 0)
        rl.append(f"{tp}/{tp + fn}")
        pl.append(f"{tp}/{tp + fp}")
        print(f"detection {name}: TP={tp} FP={fp} FN={fn}")
    fig = Figure(figsize=(6, 3.5))
    ax = fig.subplots()
    x = range(len(names))
    b1 = ax.bar([i - 0.2 for i in x], recall, 0.4, label="Recall")
    b2 = ax.bar([i + 0.2 for i in x], precision, 0.4, label="Precision", hatch="//")
    label_bars(ax, b1, rl)
    label_bars(ax, b2, pl)
    ax.set_xticks(list(x), names)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Proportion")
    ax.set_title("Detection on 56 (account, rule) pairs, 7 seeded defects")
    ax.legend(loc="lower left", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "fig_detection.png", dpi=200)


def fig_noise() -> None:
    v1 = {r["account"] for r in read(ROOT / "groundtruth" / "register.csv")}
    names, found, other = [], [], []
    for name, path in NOISE.items():
        fails = [r for r in read(path) if r["status"] == "FAIL" and r["account"] in v1]
        tp = Counter(r["classification"] for r in read(DETECTION[name]))["TP"]
        names.append(name)
        found.append(tp)
        other.append(len(fails) - tp)
        print(f"noise {name}: FAIL={len(fails)} seeded found={tp} other={len(fails) - tp}")
    fig = Figure(figsize=(6, 3.5))
    ax = fig.subplots()
    b1 = ax.bar(names, found, label="Seeded defects found")
    b2 = ax.bar(names, other, bottom=found, label="Other FAIL findings", hatch="//")
    label_bars(ax, b2, [f"{f + o} total" for f, o in zip(found, other, strict=True)])
    ax.set_ylabel("FAIL findings")
    ax.set_title("FAIL findings per tool on the 8-account lab")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "fig_noise.png", dpi=200)
    del b1


def fig_ranking_and_sensitivity(re) -> None:
    priority, pairs = re.ground_truth()
    azprio = re.tool_items(AZ_NORM, ROOT / "evaluation/mapping_azprio.csv", "check_id", True)
    per_account = Counter(acct for acct, _ in azprio)
    rankers = {
        "azprio": azprio,
        "Defect count": {i: float(per_account[i[0]]) for i in azprio},
        "Flat list": dict.fromkeys(azprio, 1.0),
        "Prowler": re.tool_items(PR_NORM, ROOT / "evaluation/mapping_prowler.csv", "check_id", False),
        "Defender": re.tool_items(DF_NORM, ROOT / "evaluation/mapping_defender.csv", "recommendation", False),
    }
    conc, eff = {}, {}
    for name, items in rankers.items():
        conc[name] = re.concordance(items, pairs)[0]
        e, covered = re.effort(items, priority)
        eff[name] = (e, covered)
        print(f"ranking {name}: concordance={conc[name]:.3f} effort={e} coverage={covered}/{len(priority)}")

    fig = Figure(figsize=(9, 3.5))
    ax1, ax2 = fig.subplots(1, 2)
    b = ax1.bar(list(conc), list(conc.values()))
    label_bars(ax1, b, [f"{v:.2f}" for v in conc.values()])
    ax1.set_ylim(0, 1.15)
    ax1.set_title("Dominance concordance (6 pairs)")
    ax1.tick_params(axis="x", labelrotation=20)
    complete = {k: v[0] for k, v in eff.items() if v[1] == len(priority)}
    b = ax2.bar(list(complete), list(complete.values()), hatch="//")
    label_bars(ax2, b, [f"{v:.2f}" for v in complete.values()])
    ax2.set_title("Effort to cover 7 priority findings (lower is better)")
    ax2.set_ylabel("Expected position of last priority finding")
    ax2.tick_params(axis="x", labelrotation=20)
    ax2.text(0.98, 0.95, "Defender omitted: only 3/7 reported", transform=ax2.transAxes,
             ha="right", va="top", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "fig_ranking.png", dpi=200)

    efforts = re.sensitivity(AZ_SNAP, priority)
    efforts.sort()
    median = (efforts[499] + efforts[500]) / 2
    print(f"sensitivity: median={median:.2f} min={efforts[0]:.2f} max={efforts[-1]:.2f}")
    fig = Figure(figsize=(6, 3.5))
    ax = fig.subplots()
    ax.hist(efforts, bins=24)
    for value, text, style in [(9.0, "azprio (chosen weights)", "-"), (10.0, "defect count", "--"),
                               (12.25, "flat list", ":"), (median, "median, random weights", "-.")]:
        ax.axvline(value, linestyle=style, color="black", linewidth=1, label=f"{text}: {value:.2f}")
    ax.set_xlabel("Effort (expected position of last priority finding)")
    ax.set_ylabel("Weight sets (of 1000)")
    ax.set_title("azprio effort under 1000 random weight sets")
    ax.legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(OUT / "fig_sensitivity.png", dpi=200)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    fig_detection()
    fig_noise()
    fig_ranking_and_sensitivity(load_rank_eval())
    print("figures written:", sorted(p.name for p in OUT.glob("*.png")))


if __name__ == "__main__":
    main()
