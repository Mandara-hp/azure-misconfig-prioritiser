# Decision log

Format: ID | date | decision | reason | alternatives considered

## D001 | 2026-10-08 | New repository for the implementation
Reason: clean, auditable history from the first commit.

## D002 | 2026-10-08 | Code on local disk at ~/Projects, outside OneDrive and iCloud
Reason: sync clients corrupt .git and .venv; OneDrive reserved for evidence and ethics.

## D003 | 2026-10-08 | Python 3.14.8 virtual environment, all dependencies pinned via pip freeze
Reason: reproducibility of results; azure-mgmt-resource fixed at 26.0.0 (import path azure.mgmt.resource.resources).
Verified: all four management clients import; DefaultAzureCredential authenticates.

## D004 | 2026-10-08 | Authenticate with DefaultAzureCredential reusing az login
Reason: no secrets in code or repo (handbook 13.3); same code path works in automation.

## D005 | 2026-10-08 | Private GitHub repo Mandara-hp/azure-misconfig-prioritiser
Reason: lab contains deliberately insecure templates; handbook permits private repos with explicit staff access.
Access to be granted to the supervisor and markers at submission.

## D006 | 2026-10-08 | Subscription confirmed empty before lab build
Reason: known-clean starting state; no residual resources consuming credit.

## D007 | 2026-10-08 | CW1 timeline treated as indicative
Reason: schedule driven by CW2 deadline (14 Dec 2026) and credit expiry (~4 Nov 2026). Deviations recorded here for the CW2 plan-vs-actual comparison.

## D008 | 2026-10-08 | Rules file and register stored as CSV
Reason: stdlib-readable, diffable, opens in Excel, suitable for report appendices.
Alternatives: YAML (extra dependency), JSON (poor for tabular review).

## D009 | 2026-10-08 | Rule-level facts taken from CIS v6.0.0 (19 Apr 2026) PDF
Reason: titles, profile level, assessment status and audit properties verified against each rule's Audit section. Titles verbatim; defaults paraphrased (PDF not redistributed).

## D010 | 2026-10-08 | Every lab storage account gets one empty private blob container
Reason: CIS 9.2.1/9.2.2 audits apply only to accounts with containers; without one, soft-delete ground truth is ambiguous. No data is stored (ethics: dummy/no data).

## D011 | 2026-10-08 | Unset (null) property values treated as non-compliant where CIS defines null as permissive
Reason: CIS 9.3.1.3 states null permits Shared Key. Lab sets all values explicitly; rule matters for scanner correctness and comparator behaviour.

## D012 | 2026-10-08 | CIS 9.3.3.1 (Default to Entra authorization in portal) excluded
Reason: affects portal default authorisation method only; does not restrict access methods, so no attack-surface effect for risk ranking.
Alternatives: include as 8th rule (rejected: near-zero-risk item dilutes ranking test).

## D013 | 2026-10-08 | Note for network stage: CIS 7.1/7.2 audit all NSGs regardless of attachment
Implication: unattached-NSG design is CIS-valid; Defender's mapped policy is VM-scoped, so a Defender miss is a coverage finding, not a lab flaw. To confirm empirically.
