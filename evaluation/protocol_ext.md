# Evaluation protocol: network + IAM extension (detection only, v1)

Frozen at git tag `evaluation-protocol-ext-v1`, after `groundtruth-v3` and before any extension scan. Applies the rules of `evaluation/protocol.md` (unit, classification, metrics) to the extension register. Changes require a new tag and a logged decision.

## Unit of analysis
(object, rule) pairs in `groundtruth/register_ext.csv`: 5 NSGs x {7.1, 7.2} + 3 custom roles x {5.4} = 13 pairs (5 seeded, 8 compliant). CIS v6.0.0, Level 1, Automated.

## Mappings (strict, same-setting)
- Prowler 5.44.0 (`evaluation/mapping_prowler_ext.csv`, from Prowler's cis_6.0_azure.json): 7.1 network_rdp_internet_access_restricted; 7.2 network_ssh_internet_access_restricted; 5.4 iam_subscription_roles_owner_custom_not_created.
- Defender for Cloud free (`evaluation/mapping_defender_ext.csv`, via CIS-listed policy IDs through the default MCSB assignment): 7.1/7.2 -> "Management ports should be closed on your virtual machines" (policy 22730e10; rule scoped to virtual machines only); 5.4 -> no Defender recommendation (policy a451c1ef is assigned with effect Audit, but no recommendation is linked; results surface only in Azure Policy compliance).
- azprio: native CIS rule IDs (identity mapping).

## Defender: primary and secondary measures
- Primary (consistent with the storage evaluation): Defender recommendations (`az security assessment list`), snapshot timestamped.
- Secondary, reported separately and never merged into the primary score: Azure Policy compliance state of policy a451c1ef (MCSB initiative assigned by Defender) for the 3 lab roles (`az policy state list`), classified with the same TP/FP/FN/TN rules on the 5.4 rows only.

## Pre-registered predictions
| Tool | TP | FN | FP | TN | Basis |
|---|---|---|---|---|---|
| Prowler 5.44.0 | 4 | 1 (nsg-sshmulti 7.2) | 0 | 8 | D070: loader reads only destinationPortRange; plural destinationPortRanges never loaded |
| Defender free, primary | 0 | 5 | 0 | 8 | D071: management-ports policy is VM-scoped (no VMs, NSGs unattached); no recommendation for 5.4 |
| Defender secondary (5.4 policy state) | 1 | 0 | 2 | 0 | D071: policy rule flags every custom role regardless of actions or scope |
| azprio | 5 | 0 | 0 | 8 | Rules implement the CIS audit logic; circularity caveat as D040 |

Falsifiable: any deviation is reported and explained, not corrected after the fact.

## Interpretation limits
Small n (13 pairs, 5 seeded). Unattached NSGs and never-assigned roles by design (ethics, D064); attached-NSG behaviour and role-assignment rules (5.7, 5.3.3) are out of scope. Detection only: no ranking evaluation for the extension (D065).
