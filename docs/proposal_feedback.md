# CW1 proposal feedback (released 2026-10-20; result: pass)

## Feedback (verbatim)
The distinction between detection accuracy and risk-prioritisation effectiveness needs to be clearer. Defining measurable evaluation criteria and explaining how the proposed tool will be assessed against existing solutions would strengthen the research design and improve the academic rigour of the project. The review would benefit from comparing the methodologies, findings, and limitations of the selected studies more explicitly and incorporating additional high-quality academic sources. Furthermore, the research gap should be articulated more precisely to demonstrate how the proposed Azure-specific approach contributes to existing knowledge. Establishing specific milestones and acceptance criteria for each phase would improve the overall feasibility and robustness of the project. The rest is good to go.

## Response plan
| # | Point | Status in project | Dissertation action |
|---|---|---|---|
| 1 | Detection vs prioritisation | Separate protocols, registers, metrics and tags (evaluation-protocol-v1 / ranking-protocol-v1) | Two research questions with separate metrics; extension is detection only |
| 2 | Measurable criteria vs existing tools | Metrics, mappings and predictions frozen before scans; comparators Prowler, Defender | Criteria table: RQ, metric, calculation, comparator, evidence |
| 3 | Literature comparison and sources | Not covered by code | Study comparison table; add peer-reviewed sources |
| 4 | Precise research gap | Results provide evidence (mapping/loader defects exposed by pre-registered ground truth) | Gap statement, each claim supported by literature from point 3 |
| 5 | Milestones and acceptance criteria | Git tags with verification / freeze conditions | Milestones table generated from tag dates and decisions log |
