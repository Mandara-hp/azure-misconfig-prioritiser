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
