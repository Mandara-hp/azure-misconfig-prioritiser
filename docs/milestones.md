# Milestones and acceptance criteria

Completed milestones are git tags; dates are tag dates (`git for-each-ref --sort=taggerdate refs/tags`). Planned milestones state their acceptance criterion in advance.

| # | Phase | Date | Acceptance criterion | Evidence |
|---|---|---|---|---|
| 0 | Ethics approval | 2026-10-05 | Approval granted before any lab deployment (first deployment 2026-10-08) | approval record (OneDrive `ethics/`) |
| 0a | CW1 proposal | submitted 2026-10-12; passed 2026-10-20 | Proposal submitted by deadline; feedback recorded and each point mapped to an action | `docs/proposal_feedback.md` |
| 1 | Storage detection ground truth | 2026-10-08 | Lab deployed; independent Azure CLI verifier confirms all 56 (account, rule) pairs match the register before any scan | tag `groundtruth-v1`; `results/verification/2026-10-08_lab-v1_verification.txt` |
| 2 | Detection protocol | 2026-10-08 | Metrics, comparator mappings and predictions frozen before any scan | tag `evaluation-protocol-v1`; `evaluation/protocol.md` |
| 3 | Ranking ground truth | 2026-10-08 | 3 combined accounts, 21 pairs, 6 dominance pairs; verifier 21/21 | tag `groundtruth-v2`; `results/verification/2026-10-08_lab-ranking-v1_verification.txt` |
| 4 | Ranking protocol | 2026-10-08 | Ranking metrics and predictions frozen before any ranking result | tag `ranking-protocol-v1` |
| 5 | Storage results | 2026-10-09 | All three tools scored by `tools/score.py`; ranking evaluated; every outcome compared with its prediction | tag `results-v1`; `results/` |
| 6 | Network/IAM ground truth | 2026-10-10 | 8 objects, 13 pairs, 5 seeded; verifier 13/13; NSGs unattached, roles never assigned | tag `groundtruth-v3`; `results/verification/2026-10-10_lab-ext-v1_verification.txt` |
| 7 | Extension protocol | 2026-10-21 | Mappings and predictions frozen (from tool source and catalogue analysis) before any extension scan | tag `evaluation-protocol-ext-v1`; `evaluation/protocol_ext.md` |
| 8 | Extension results | 2026-10-21 | All measures scored against frozen register; storage results reproduced byte-for-byte after code change; 65 tests pass | tag `results-v2`; `results/ext/` |
| 8a | Offline reproducibility | 2026-10-24 | Every frozen score file re-generated from committed data without Azure; 7/7 identical | `tools/check_frozen.py`; D089 |
| 8b | Pre-teardown re-verification | 2026-10-24 | Verifiers re-run on all three environments: 56/56, 21/21, 13/13 | `results/verification/2026-10-24_*`; D090 |
| 8c | Combined prioritisation across all three categories | 2026-10-25 | Weights and predictions frozen before code; live scan meets all four predictions; storage unchanged; 79 tests pass | tags `combined-scan-protocol-v1`, `results-v3`; D091, D092 |
| 8d | Remediation demonstration | 2026-11-02 | One defect fixed; rescan removes exactly that finding and leaves all other scores unchanged, as pre-registered | `results/remediation/`; D094, D095 |
| 9 | Results to supervisor | planned 2026-11-13 (supervision meeting; written update beforehand) | Results presented and discussed; feedback logged in `docs/supervision_log.md` | supervision log |
| 10 | Lab teardown | 2026-11-02 (credit expiry 2026-11-04) | `az group show -n rg-misconfig-lab` reports not found and `az role definition list --custom-role-only true` returns no lab roles, and `az deployment sub show -n lab-ext-iam-v1` reports not found | decisions log |
| 11 | Full draft | planned 2026-11-20 | All chapters assembled in one document; every result cites a tag or results file; every reference verified against its publisher record | report draft |
| 12 | Draft to supervisor | planned end of November (date to agree at 2026-11-13 meeting) | Draft emailed; feedback logged in `docs/supervision_log.md` and each point mapped to an action | supervision log |
| 13 | Final freeze | planned 2026-12-11 | Word count within 6,300-7,700; README final; tag `submission-v1` created and pushed | tag `submission-v1` |
| 14 | Submission | 2026-12-14 (CW2 deadline) | Report and repository access submitted by the deadline | submission receipt |
