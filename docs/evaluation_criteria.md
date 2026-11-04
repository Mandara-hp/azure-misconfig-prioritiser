# Evaluation criteria (proposal feedback points 1 and 2)

Detection accuracy (RQ1) and prioritisation effectiveness (RQ2) are evaluated separately: different ground-truth registers, protocols, metrics and tags. All criteria, comparator mappings and predictions were frozen before the corresponding scans.

## RQ1 - Detection accuracy

| Metric | Calculation | Unit of analysis | Comparators | Frozen in | Evidence |
|---|---|---|---|---|---|
| Precision | TP / (TP + FP) | (account, rule) pair; (object, rule) pair for extension | Prowler 5.44.0; Defender for Cloud free (MCSB) | `evaluation-protocol-v1`; `evaluation-protocol-ext-v1` | `results/*/..._score.txt`; `results/ext/` |
| Recall | TP / (TP + FN) | as above | as above | as above | as above |
| False-positive rate | FP / (FP + TN) | as above | as above | as above | as above |
| Prediction agreement | Observed TP/FP/FN/TN equal to pre-registered prediction (yes/no, deviations explained) | per tool | as above | protocol files | storage: Prowler D028 -> D031, Defender D029 -> D053, azprio D040 -> D041, ranking D050; extension: predictions D070-D072 -> results D074-D077 |

Classification rule (tools/score.py): a pair is flagged if and only if a check mapped to that rule reports FAIL for that object; unmapped checks are out of scope and never count as FP.
Scale: storage 56 pairs (7 seeded); extension 13 pairs (5 seeded); Defender secondary (Azure Policy) on 3 rule-5.4 pairs, reported separately.

## RQ2 - Prioritisation effectiveness (storage only)

| Metric | Calculation | Comparators / baselines | Frozen in | Evidence |
|---|---|---|---|---|
| Dominance concordance | Share of the 6 pre-defined dominance pairs ranked in the correct order (exact tie handling as in the ranking protocol) | Prowler severity; Defender severity; defect-count baseline; flat list | `ranking-protocol-v1` | `results/ranking/2026-10-09_ranking_eval.txt` |
| Effort | Expected position of the last of the 7 priority findings (lower is better) | as above | `ranking-protocol-v1` | as above |
| Weight sensitivity | Effort under 1000 random weight sets (median, min, max) vs the chosen weights | defect-count baseline, flat list | `ranking-protocol-v1` | `figures/fig_sensitivity.png`; decision D050 |

The ranking evaluation (RQ2) covers storage only. Since azprio 0.2.0, network/IAM findings are also risk-scored and ranked (D091-D092), but no dominance pairs were defined for them, so RQ2 is not evaluated for those rules.

## Known threats to validity (to discuss)
- Circularity: azprio's rules implement the same CIS controls as the ground truth (D040); its detection shows correctness, not general superiority.
- Small, controlled lab; seeded defects; unattached NSGs and unassigned roles by design (ethics, D064).
- Comparator versions pinned (Prowler 5.44.0; Defender free tier, MCSB); results may differ for other versions or paid tiers.
