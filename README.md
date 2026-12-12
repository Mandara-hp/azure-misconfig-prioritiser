# azure-misconfig-prioritiser (azprio)

MSc Cybersecurity individual project (7005SCN), Coventry University.
**Automated Detection and Risk-Prioritisation of Cloud Misconfigurations in Microsoft Azure Environments.**

**Research question:** to what extent can automated risk-prioritisation of Azure security misconfigurations improve on standard flat compliance-checklist reporting, in terms of detection accuracy and practical usefulness for remediation?

The project builds a small Azure lab with deliberately seeded misconfigurations (known ground truth), a Python tool (`azprio`) that detects them against the CIS Microsoft Azure Foundations Benchmark v6.0.0 and ranks them by risk, and evaluates it against Prowler and Microsoft Defender for Cloud under protocols frozen before any results existed.

## Start here

- **Results:** summarised under *Results* below; every number links to a committed results file.
- **Check them yourself, without Azure:** `python -m pytest -q` (86 tests) and `python tools/check_frozen.py` (re-scores every frozen run; expect `ALL MATCH`).
- **How and when each decision was made:** `docs/decisions.md` (dated decision log), `docs/milestones.md`, `docs/supervision_log.md`.
- **The Azure test environment was deleted on 2 November 2026** after the evaluation (credit expiry); it can be rebuilt from `lab/*.bicep` (see *Reproducing*).

## Repository map

| Path | Contents |
|---|---|
| `groundtruth/` | CIS rules, detection register (56 pairs), ranking-set register (21 pairs), dominance pairs, combined-account definitions; network/IAM rules, objects and register (13 pairs) |
| `lab/` | Infrastructure as code: `main.bicep` (8 single-defect accounts), `ranking.bicep` (3 combined-defect accounts), `ext_network.bicep` (5 NSGs, unattached), `ext_iam.bicep` (3 custom roles, never assigned) |
| `src/azprio/` | The tool: `collect.py` and `collect_ext.py` (Azure SDK, read-only), `rules.py` and `rules_ext.py` (CIS rules), `evaluate.py`, `scoring.py` (risk model), `stats.py` (Wilson intervals), `__main__.py` (CLI) |
| `tests/` | Offline unit tests (pytest; no Azure needed) |
| `tools/` | Evidence tooling: register generators, independent CLI verifier, comparator normalisers, scorer, ranking evaluator, Defender catalogue mapper |
| `evaluation/` | Frozen protocols (detection, ranking), comparator mappings, Defender catalogue snapshot |
| `results/` | Redacted results: verification reports, scans, scores, ranking evaluation, combined scan, remediation demonstration, confidence intervals |
| `figures/` | Report figures generated from the frozen results |
| `docs/` | `decisions.md` (dated decision log: every design choice, prediction and result), `milestones.md`, `supervision_log.md`, `evaluation_criteria.md`, `proposal_feedback.md` |

## Frozen milestones (git tags)

| Tag | Freezes |
|---|---|
| `groundtruth-v1` | Detection lab and register (8 accounts, 56 pairs), verified 56/56 by an independent tool (Azure CLI) |
| `evaluation-protocol-v1` | Detection protocol, comparator mappings and pre-registered detection predictions |
| `groundtruth-v2` | Ranking set (3 combined accounts, 21 pairs, 6 dominance pairs), verified 21/21 |
| `ranking-protocol-v1` | Ranking protocol and pre-registered ranking predictions |
| `results-v1` | Storage detection and ranking results |
| `groundtruth-v3` | Network/IAM extension lab and register (5 NSGs, 3 custom roles, 13 pairs), verified 13/13 |
| `evaluation-protocol-ext-v1` | Extension protocol, comparator mappings and pre-registered predictions |
| `results-v2` | Extension detection results |
| `combined-scan-protocol-v1` | Network/IAM risk weights and combined-scan predictions, frozen before the code |
| `results-v3` | Combined scan: storage, network and identity ranked in one list |
| `context-protocol-v1` | Additional contextual factors and scenario predictions, frozen before the code |
| `results-v4` | Scenario analysis of the contextual factors on the frozen combined snapshot |

## Results

Detection (56 (account, rule) pairs; scored by `tools/score.py`):

| Tool | TP | FP | FN | TN | Precision | Recall | Evidence |
|---|---|---|---|---|---|---|---|
| azprio 0.1.0 | 7 | 0 | 0 | 49 | 7/7 | 7/7 | `results/azprio/20261008T153836Z_azprio_score.txt` |
| Prowler 5.44.0 | 6 | 0 | 1 | 49 | 6/6 | 6/7 | `results/prowler/20261008T133942Z_prowler_score.txt` |
| Defender for Cloud (free, MCSB 57.60.0) | 3 | 0 | 4 | 49 | 3/3 | 3/7 | `results/defender/20261009T115220Z_defender_score.txt` |

Prowler's single miss (CIS 9.2.1) was predicted from its source code before the scan: its check reads container soft delete instead of blob soft delete (decisions D028, D031). Reported upstream by the author as prowler-cloud/prowler#13137 (D086).

Ranking (11 accounts; `tools/rank_eval.py`; `results/ranking/2026-10-09_ranking_eval.txt`):

| Ranker | Dominance concordance (6 pairs) | Effort to cover 7 priority findings |
|---|---|---|
| azprio (chosen weights) | 1.000 | 9.00 |
| Defect-count baseline | 1.000 | 10.00 |
| Flat list | 0.500 | 12.25 |
| Prowler 5.44.0 (severity, 104 FAIL findings) | 0.500 | 23.62 |
| Defender for Cloud free (severity, 21 FAIL findings) | 0.250 | incomplete: 3 of 7 reported |

Sensitivity: azprio effort over 1000 random weight sets: median 11.00, min 7.00, max 13.00. Context-aware ordering is robust to weights; the effort advantage over the defect-count baseline is not (decision D050).

Network/IAM extension (13 (object, rule) pairs, 5 seeded; CIS 7.1, 7.2, 5.4; detection only; protocol `evaluation-protocol-ext-v1`):

| Tool | TP | FP | FN | TN | Precision | Recall | Evidence |
|---|---|---|---|---|---|---|---|
| azprio 0.1.0 | 5 | 0 | 0 | 8 | 5/5 | 5/5 | `results/ext/20261021T170523Z_azprio_score.txt` |
| Prowler 5.44.0 | 4 | 0 | 1 | 8 | 4/4 | 4/5 | `results/ext/20261021T170703Z_prowler_score.txt` |
| Defender for Cloud (free), recommendations | 0 | 0 | 5 | 8 | n/a | 0/5 | `results/ext/20261021T170845Z_defender_score.txt` |
| Defender for Cloud (free), Azure Policy a451c1ef (secondary; 5.4 rows only) | 1 | 2 | 0 | 0 | 1/3 | 1/1 | `results/ext/20261021T170845Z_defender-policy_score.txt` |

All four outcomes equal the predictions frozen before any extension scan (D072). Prowler's miss (`nsg-sshmulti`: SSH open to the Internet via a port list) was predicted from its source: the loader never reads `destinationPortRanges` (D070). This defect had already been reported independently upstream (prowler-cloud/prowler#12854, fix proposed in #12866; D085); this project's contribution is the pre-registered prediction and its empirical confirmation. Defender's management-ports recommendation evaluates virtual machines only, so unattached NSGs are not assessed; no recommendation covers 5.4, and the custom-role policy flags every custom role (D071, D076). Extension figure: `python tools/make_figures_ext.py`.

Combined scan (azprio 0.2.0, decisions D091-D092): `python -m azprio scan` now collects storage, NSGs and custom roles and ranks all FAIL findings in one list (`results/combined/20261025T155533Z_azprio_ranked.csv`: 18 findings). Network/IAM weights: RDP 6, SSH 6, wildcard custom role 3, context fixed at 1 because the lab NSGs are unattached and roles unassigned. All predictions were frozen before the run (tag `combined-scan-protocol-v1`) and met; storage results are unchanged. `--storage-only` reproduces 0.1.0 behaviour.

Contextual factors (azprio 0.3.0, decisions D097-D098): following supervisor feedback that the model was exposure-adjusted rather than fully contextual, the scorer takes four optional factors, each neutral (x1) when absent: data sensitivity (tag `dataClassification` = confidential or restricted, x1.5), workload criticality (tag `environment` = production, x1.5), NSG attachment (x2 for 7.1 and 7.2) and custom-role assignment (x2 for 5.4). Every frozen result is unchanged (`tools/check_frozen.py`: ALL MATCH). Their effect is shown by scenario analysis on the frozen combined snapshot (`python tools/scenarios.py`, outputs in `results/scenarios/`): attaching the SSH NSG moves its finding from position 8 to 1 of 18, assigning the wildcard role from 14 to 6, and tagging the account without HTTPS enforcement as production and confidential from 15 to 12. All five pre-registered predictions were met (tags `context-protocol-v1`, `results-v4`).

Remediation demonstration (D094-D095): after anonymous access was disabled on `stanon`, a rescan (`results/remediation/20261102T165613Z_azprio_ranked.csv`) showed 17 findings instead of 18, with `stanon` removed and every other score unchanged, as predicted in advance.

95% Wilson intervals for every recall and precision value: `results/intervals.txt` (`python tools/intervals.py`). With so few seeded defects the intervals overlap, so differences between tools are not statistically distinguishable; explained causes of each miss carry the argument.

Figures for the report (`figures/`) are generated from the frozen result files with `python tools/make_figures.py` (requires matplotlib; numbers are printed for checking).

## Checking the results without Azure

All normalised tool outputs and score files are committed, so the detection results can be checked offline (no Azure account or lab needed):

```bash
python -m pytest -q                 # offline unit tests
python tools/check_frozen.py        # re-scores every frozen run from committed files; expect "ALL MATCH"
python tools/intervals.py           # recomputes 95% Wilson intervals; git diff results/intervals.txt should be empty
```

## Reproducing

Tested with: Python 3.14.8, Azure CLI 2.90.0, Bicep CLI 0.47.16 (via `az bicep`), Prowler 5.44.0 (Homebrew, pinned).

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt && python -m pip install -e . --no-deps
python -m pytest -q                      # offline unit tests

az login
az group create --name rg-misconfig-lab --location uksouth
az deployment group create -g rg-misconfig-lab -n lab-v1 --template-file lab/main.bicep
az deployment group create -g rg-misconfig-lab -n lab-ranking-v1 --template-file lab/ranking.bicep --mode Incremental
python tools/verify_lab.py groundtruth/register.csv lab-v1
python tools/verify_lab.py groundtruth/register_ranking.csv lab-ranking-v1

SUB=$(az account show --query id -o tsv)
python -m azprio scan --subscription "$SUB" --resource-group rg-misconfig-lab --out results/azprio
prowler azure --az-cli-auth --service storage --output-formats json-ocsf csv \
  --output-directory raw/prowler --output-filename prowler_storage_RUNID --ignore-exit-code-3
python tools/normalize_prowler.py raw/prowler/prowler_storage_RUNID.ocsf.json
# Defender for Cloud (free tier): only after every lab account shows assessments (can take up to ~1 day)
mkdir -p raw/defender
PYTHONWARNINGS=ignore az security assessment list -o json > raw/defender/defender_assessments_RUNID.json
PYTHONWARNINGS=ignore az security assessment-metadata list -o json > raw/defender/defender_metadata_RUNID.json
python tools/normalize_defender.py raw/defender/defender_assessments_RUNID.json
python tools/score.py results/azprio/<run>_azprio_normalized.csv evaluation/mapping_azprio.csv check_id
python tools/rank_eval.py <azprio_normalized.csv> <azprio_snapshot.json> <prowler_normalized.csv> [<defender_normalized.csv>]
```

Cost: the lab holds empty storage accounts only (negligible cost). Teardown removes every lab resource and **cannot be undone**: `python tools/teardown.py` (dry run by default; `--execute` asks for the resource group name to be typed).

### Network/IAM extension (`results-v2`)

Deploy `lab/ext_network.bicep` (resource group) and `lab/ext_iam.bicep` (subscription scope) as in decision D068, then:

```bash
python tools/verify_ext.py      # independent CLI verification, expect 13/13
python tools/scan_ext.py        # azprio, read-only -> raw/ext/azprio_<run>/
prowler azure --az-cli-auth --service network iam --output-formats json-ocsf csv \
  --output-directory raw/ext/prowler --output-filename prowler_ext_RUNID --ignore-exit-code-3
# Defender (decision D076): az security assessment list, az policy state list (policy a451c1ef) and
# az role definition list --custom-role-only true, saved under raw/ext/defender_<run>/
python tools/normalize_ext.py --azprio raw/ext/azprio_<run>/findings_ext.csv \
  --prowler raw/ext/prowler/prowler_ext_RUNID.ocsf.json --defender raw/ext/defender_<run>
python tools/score.py results/ext/<run>_prowler_normalized.csv evaluation/mapping_prowler_ext.csv check_id \
  --register groundtruth/register_ext.csv --protocol evaluation-protocol-ext-v1
# Defender secondary: <run>_defender-policy_normalized.csv, key policy_id, add --rules 5.4
python tools/make_figures_ext.py
```

Teardown: `tools/teardown.py` also deletes the three subscription-scope custom roles (only if unassigned) and the subscription deployment record, which deleting the resource group alone would leave behind.

## Data handling and ethics

Ethics approval P196836 (5 October 2026), Low Risk (own Azure subscription, dummy/no data, no human participants). No data is stored in any lab account; every container is private and empty. Committed results contain logical account names, rule IDs and statuses only; raw scanner output (which contains subscription and tenant identifiers) is kept in the git-ignored `raw/` folder. The collector stores only whitelisted fields (decision D042). The CIS Benchmark PDF is not redistributed.

## Main limitations

- The same person designed the lab and the tool, so azprio's detection (12/12) is expected by construction; the comparison shows correctness and explains the comparators' misses rather than proving general superiority (D040).
- Scoring weights were set with the dominance pairs known; claims rest on structure and the sensitivity analysis over 1,000 random weight sets (D048, D050).
- Small lab: 12 seeded misconfigurations (7 storage, 5 network/IAM), 6 dominance pairs, 7 priority findings; confidence intervals overlap, so no statistical significance is claimed.
- The ranking evaluation covers storage only; network/IAM findings are scored and ranked (D091-D092) but were not evaluated against dominance pairs.
- For ethical reasons the network/IAM objects were never live: NSGs unattached and custom role definitions never assigned (D064); role assignments are future work.
- Comparators ran in default configurations (Prowler 5.44.0; Defender for Cloud free foundational CSPM); other versions or paid tiers may differ.
- Internet exposure is the only contextual factor evaluated against ground truth. Data sensitivity, workload criticality and attachment/assignment are demonstrated by scenario analysis, not validated; their multipliers are design choices, and the collectors do not yet gather resource tags or role assignments. Compensating controls beyond network rules, and evidence of active use, need runtime telemetry (activity logs, traffic) and are future work (D097-D098).

## Licensing and third-party resources

- azprio's own code was written for this project and is shared for assessment and review.
- Prowler 5.44.0 (Apache License 2.0) and Microsoft Defender for Cloud were used only as comparators; neither is redistributed here.
- The Azure SDK for Python is used under the MIT License and installed from PyPI, not included in this repository.
- CIS Microsoft Azure Foundations Benchmark content is not redistributed: control numbers and titles are cited and requirements paraphrased.
- Raw scanner outputs contain subscription identifiers and are deliberately not included; only redacted results are published.
