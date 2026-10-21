"""Figure for the network/IAM extension (results-v2): recall and precision per measure (D080).

Reads the committed results/ext/*_scored_pairs.csv. Storage figures (make_figures.py) are untouched.
"""

import csv
from collections import Counter
from pathlib import Path

from matplotlib.figure import Figure

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "results" / "ext"
OUT = ROOT / "figures"
MEASURES = {
    "azprio": "20261021T170523Z_azprio",
    "Prowler 5.44.0": "20261021T170703Z_prowler",
    "Defender\n(recommendations)": "20261021T170845Z_defender",
    "Defender policy\n(5.4 only, n=3)": "20261021T170845Z_defender-policy",
}


def label_bars(ax, bars, labels) -> None:
    for bar, text in zip(bars, labels, strict=True):
        ax.annotate(text, (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    ha="center", va="bottom", fontsize=8, xytext=(0, 2), textcoords="offset points")


def main() -> None:
    names, recall, precision, rl, pl = [], [], [], [], []
    for name, stem in MEASURES.items():
        with (EXT / f"{stem}_scored_pairs.csv").open(newline="", encoding="utf-8") as f:
            c = Counter(r["classification"] for r in csv.DictReader(f))
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        names.append(name)
        recall.append(tp / (tp + fn) if tp + fn else 0)
        precision.append(tp / (tp + fp) if tp + fp else 0)
        rl.append(f"{tp}/{tp + fn}")
        pl.append(f"{tp}/{tp + fp}" if tp + fp else "n/a")
        print(f"{name.splitlines()[0]}: TP={tp} FP={fp} FN={fn} TN={c['TN']}")
    fig = Figure(figsize=(7, 3.8))
    ax = fig.subplots()
    x = range(len(names))
    b1 = ax.bar([i - 0.2 for i in x], recall, 0.4, label="Recall")
    b2 = ax.bar([i + 0.2 for i in x], precision, 0.4, label="Precision", hatch="//")
    label_bars(ax, b1, rl)
    label_bars(ax, b2, pl)
    ax.set_xticks(list(x), names, fontsize=8)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Proportion")
    ax.set_title("Network/IAM extension: 13 (object, rule) pairs, 5 seeded defects")
    ax.legend(loc="center", bbox_to_anchor=(0.62, 0.55), fontsize=8)
    fig.tight_layout()
    OUT.mkdir(exist_ok=True)
    fig.savefig(OUT / "fig_detection_ext.png", dpi=200)
    print("written figures/fig_detection_ext.png")


if __name__ == "__main__":
    main()
