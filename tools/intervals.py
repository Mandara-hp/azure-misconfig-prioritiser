"""Recall and precision with 95% Wilson intervals for every scored run (results-v1, results-v2) (D088).

Reads committed *_scored_pairs.csv files only; writes results/intervals.txt.
"""

import csv
from collections import Counter
from pathlib import Path

from azprio.stats import wilson

ROOT = Path(__file__).resolve().parent.parent
RUNS = [
    ("Storage", "azprio", "results/azprio/20261008T153836Z_azprio_scored_pairs.csv"),
    ("Storage", "Prowler 5.44.0", "results/prowler/20261008T133942Z_prowler_scored_pairs.csv"),
    ("Storage", "Defender (recommendations)", "results/defender/20261009T115220Z_defender_scored_pairs.csv"),
    ("Network/IAM", "azprio", "results/ext/20261021T170523Z_azprio_scored_pairs.csv"),
    ("Network/IAM", "Prowler 5.44.0", "results/ext/20261021T170703Z_prowler_scored_pairs.csv"),
    ("Network/IAM", "Defender (recommendations)", "results/ext/20261021T170845Z_defender_scored_pairs.csv"),
    ("Network/IAM", "Defender policy (5.4 only)", "results/ext/20261021T170845Z_defender-policy_scored_pairs.csv"),
]


def fmt(k: int, n: int) -> str:
    ci = wilson(k, n)
    return f"{k}/{n} [n/a]" if ci is None else f"{k}/{n} [{ci[0]:.2f}, {ci[1]:.2f}]"


def main() -> None:
    lines = ["Recall and precision with 95% Wilson intervals (tools/intervals.py)", "",
             f"{'Set':<12} {'Tool':<28} {'Recall [95% CI]':<20} Precision [95% CI]"]
    for group, tool, rel in RUNS:
        with (ROOT / rel).open(newline="", encoding="utf-8") as f:
            c = Counter(r["classification"] for r in csv.DictReader(f))
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        lines.append(f"{group:<12} {tool:<28} {fmt(tp, tp + fn):<20} {fmt(tp, tp + fp)}")
    lines += ["", "Small n: overlapping intervals mean differences between tools "
              "are not statistically distinguishable."]
    report = "\n".join(lines) + "\n"
    (ROOT / "results" / "intervals.txt").write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
