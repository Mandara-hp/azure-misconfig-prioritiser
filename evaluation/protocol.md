# Evaluation protocol: detection (v1)

Frozen at git tag `evaluation-protocol-v1`, after ground truth (`groundtruth-v1`) and before any comparator or project-tool scan. Changes require a new tag and a logged decision.

## Unit of analysis
The (account, rule) pair: 8 lab accounts x 7 CIS v6.0.0 rules = 56 pairs, expected states in `groundtruth/register.csv` (7 seeded non-compliant, 49 compliant).

## When a tool "flags" a pair
A tool flags a pair if and only if a check mapped to that rule reports non-compliance (Prowler FAIL; Defender Unhealthy; project tool non-compliant) for that account.
- Mappings: `evaluation/mapping_prowler.csv` (from Prowler's own cis_6.0_azure file), `evaluation/mapping_defender.csv` (traced via CIS-listed Azure Policy IDs through the assigned MCSB initiative, catalogue data only). Project tool: native CIS rule IDs.
- Strict mapping: a finding counts for a rule only if it tests the same setting as that rule.

## Classification
- TP: seeded pair flagged. FN: seeded pair not flagged.
- FP: compliant pair flagged. TN: compliant pair not flagged.
- A mapped check that errors, is not evaluated, or returns not-applicable counts as not flagged (conservative) and is listed separately.
- Findings from unmapped checks are out of scope: recorded in a separate table, never counted as FP. Out-of-scope findings on a seeded account that test a related setting are additionally labelled "adjacent".

## Metrics
Precision = TP/(TP+FP); recall = TP/(TP+FN); false-positive rate = FP/(FP+TN). Always reported with raw counts and denominators (small n: 7 seeded pairs); no statistical significance claimed.

## Comparator conditions
- Prowler 5.44.0 (Homebrew, pinned), Azure CLI authentication, run against subscription scope; results filtered to rg-misconfig-lab.
- Defender for Cloud free foundational CSPM, default MCSB assignment (v57.60.0) as found; results read only after all 8 lab accounts appear as assessed (decision D023); snapshot timestamped.
- All committed results redacted of subscription and tenant IDs.

## Pre-registered predictions
- Prowler: 6 TP, 1 FN (9.2.1 on stnosoft, mapping defect), 0 FP, 49 TN (decision D028).
- Defender free: 3 TP (9.3.8, 9.3.1.3, 9.3.4), 4 FN (9.3.2.2, 9.3.6, 9.3.7, 9.2.1), 0 FP, 49 TN (decision D029).

## Out of scope for this protocol
Ranking/prioritisation evaluation: separate protocol, frozen before any scoring results exist.
