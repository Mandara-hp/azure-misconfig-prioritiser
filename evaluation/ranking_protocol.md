# Evaluation protocol: ranking (v1)

Frozen at git tag `ranking-protocol-v1`, after `groundtruth-v2` and the approved scoring model (D048), before any ranking result exists. Changes require a new tag and a logged decision.

## Data
- Accounts: all 11 lab accounts (v1 detection set + ranking set). Seeded findings: 13 (7 + 6).
- Dominance pairs: `groundtruth/dominance_pairs.csv` (6 pairs).
- A tool *reports* finding (A, r) if a check mapped to rule r (mapping files as in evaluation-protocol-v1) FAILs on account A.
- Rank key of a reported finding: azprio - risk score (D048); Prowler/Defender - their own severity of the mapped check (Critical 4 > High 3 > Medium 2 > Low 1; if several mapped checks, the highest). Equal keys are ties.

## Metric 1 - Dominance concordance (primary)
Per pair "(A, r) should rank above (B, r)":
- 1 if A ranks above B, or A reported and B not reported;
- 0.5 if tied;
- 0 if B ranks above A, A not reported but B reported, or neither reported.
Concordance = mean over the 6 pairs.

## Metric 2 - Effort to cover the priority set (secondary)
- Priority set P: all seeded findings on internet-reachable accounts (publicNetworkAccess Enabled and defaultAction Allow), from the registers: stpubnet 9.3.2.2; stpubanon 9.3.2.2, 9.3.8; stpubkey 9.3.2.2, 9.3.1.3; stpubhttp 9.3.2.2, 9.3.4 (7 findings). Defined by lab facts only, independent of scoring weights.
- List: the tool's full list of FAIL findings in the lab resource group (all checks, including out-of-scope), ordered by rank key descending.
- Effort = expected position of the last P item when ties are read in uniformly random order. For the last tied block containing P items (starting after s items, size n, containing k P items): E = s + k(n+1)/(k+1).
- If some P items are not reported: report coverage (covered/7) and E over covered items; the result is labelled incomplete.

## Baselines
- Flat list: all of azprio's FAIL findings tied.
- Defect count: rank key = number of in-scope seeded FAILs on the finding's account.
- Random order: concordance 0.5 by definition.

## Sensitivity analysis
azprio effort recomputed for 1000 random weight sets (seed 2026; impact and exploitability ~ U(0.1, 10); multiplier ~ U(1.01, 5); network-dependence flags fixed). Report median, minimum, maximum. Concordance under random weights is already proven 1.0 by unit test.

## Pre-registered predictions
| Ranker | Concordance | Effort (E) |
|---|---|---|
| azprio (approved weights) | 1.0 | 9 |
| Defect-count baseline | 1.0 | 10 |
| Flat list | 0.5 | 12.25 |
| Prowler 5.44.0 | 0.5 (same rule, same check, same severity -> ties) | not predicted numerically; expected worse than azprio because P items share "High" with out-of-scope findings |
| Defender free | 0.25 (3 tied pairs; 3 pairs on uncovered 9.3.2.2 score 0) | incomplete: 3/7 coverage (9.3.2.2 not covered) |
| azprio sensitivity | 1.0 (proven) | median expected below flat list (12.25); range reported |

## Interpretation limits (stated before results)
- Concordance shows context-awareness; the defect-count baseline also scores 1.0 (D045).
- Weights were set with the dominance pairs known (D048); conclusions rest on structure and sensitivity, not on chosen values.
- Small lab: 6 pairs, 7 priority findings; no statistical significance claimed.
