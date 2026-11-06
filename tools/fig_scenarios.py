"""Figure: list position of each finding before and after its contextual factor (D098)."""

import csv
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SRC = "results/scenarios/context_scenarios.csv"
OUT = "figures/fig_context_scenarios.png"
CASES = [  # scenario, account, rule, label
    ("C2", "nsg-ssh", "7.2", "SSH open to the Internet (CIS 7.2)\nNSG attached"),
    ("C3", "lab-role-wildcard", "5.4", "Wildcard custom role (CIS 5.4)\nrole assigned"),
    ("C1", "stnohttps", "9.3.4", "HTTPS not enforced (CIS 9.3.4)\nproduction + confidential"),
]
INK, MUTED, GREY, BLUE = "#0b0b0b", "#52514e", "#a3a29c", "#2a78d6"

order = defaultdict(list)
for r in csv.DictReader(open(SRC)):
    order[r["scenario"]].append((r["account"], r["rule_id"]))
n = len(order["C0"])

fig, ax = plt.subplots(figsize=(7.2, 3.0), dpi=200)
for y, (sid, acc, rule, label) in enumerate(reversed(CASES)):
    before = order["C0"].index((acc, rule)) + 1
    after = order[sid].index((acc, rule)) + 1
    ax.annotate("", xy=(after, y), xytext=(before, y),
                arrowprops=dict(arrowstyle="-|>", color=BLUE, lw=2, shrinkA=6, shrinkB=6))
    ax.scatter([before], [y], s=70, color=GREY, zorder=3, edgecolor="white", linewidth=2)
    ax.scatter([after], [y], s=70, color=BLUE, zorder=3, edgecolor="white", linewidth=2)
    ax.text(before, y + 0.28, str(before), ha="center", fontsize=9, color=MUTED)
    ax.text(after, y + 0.28, str(after), ha="center", fontsize=9, color=INK, weight="bold")
    ax.text(n + 1.2, y, label, ha="right", va="center", fontsize=8.5, color=INK)

ax.set_xlim(n + 0.5, 0.5)  # position 1 (highest priority) on the right
ax.set_ylim(-0.6, len(CASES) - 0.3)
ax.set_xticks([1, 6, 12, 18])
ax.set_yticks([])
ax.set_xlabel(f"Position in the combined priority list (1 = highest, {n} findings)", fontsize=9, color=MUTED)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(GREY)
ax.tick_params(colors=MUTED, labelsize=8.5)
ax.scatter([], [], s=50, color=GREY, label="without context factor")
ax.scatter([], [], s=50, color=BLUE, label="with context factor")
ax.legend(loc="upper center", bbox_to_anchor=(0.62, 1.18), ncol=2, frameon=False, fontsize=8.5)
plt.subplots_adjust(left=0.36, right=0.98, top=0.85, bottom=0.2)
fig.savefig(OUT, facecolor="white")
print("wrote", OUT)
