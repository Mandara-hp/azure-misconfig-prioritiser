"""Risk scoring for CIS findings: storage model (decision D048) and network/IAM weights (decision D091),
plus optional contextual factors (decision D097).

risk = impact x exploitability x context
- context = multiplier for a network-dependent finding on an internet-reachable account;
- the reachability finding itself (9.3.2.2) gets the multiplier if the same account also has
  a network-dependent defect (exposure is worse when something weak is exposed);
- otherwise context = 1.
Reachable = publicNetworkAccess "Enabled" AND networkAcls.defaultAction "Allow".
Only FAIL findings are scored. Weights and multiplier are parameters so that the
sensitivity analysis can vary them without changing the structure.
"""

from collections import defaultdict
from dataclasses import dataclass

from azprio.evaluate import Finding
from azprio.rules import FAIL

REACH_RULE = "9.3.2.2"
CONTEXT_MULTIPLIER = 2


@dataclass(frozen=True)
class Weight:
    impact: float
    exploitability: float
    network_dependent: bool


# Weights chosen in D048. Grounding: CIS v6.0.0 rationale text and the ATT&CK technique CIS lists per rule.
WEIGHTS: dict[str, Weight] = {
    "9.3.8": Weight(3, 2, True),    # anonymous read without credentials; T1567
    "9.3.1.3": Weight(3, 2, True),  # account key gives full data access; T1530
    "9.3.2.2": Weight(2, 2, False), # exposure surface; T1530 (context provider)
    "9.3.4": Weight(2, 1, True),    # interception in transit; needs MITM
    "9.3.6": Weight(2, 1, True),    # weak TLS; needs MITM and downgrade
    "9.3.7": Weight(2, 1, False),   # replication to attacker tenant; needs write rights; T1565.001
    "9.2.1": Weight(2, 1, False),   # unrecoverable deletion; needs delete rights; T1485
}


@dataclass(frozen=True)
class ScoredFinding:
    account: str
    rule_id: str
    score: float
    reachable: bool
    rationale: str


# Additional contextual factors (decision D097). Each is neutral (x1) when its field is absent,
# so every result produced before azprio 0.3.0 is unchanged.
BUSINESS_MULTIPLIER = 1.5
ATTACHMENT_MULTIPLIER = 2
SENSITIVE_CLASSES = {"confidential", "restricted"}
ATTACHMENT_RULES = {"7.1": "attached", "7.2": "attached", "5.4": "assigned"}


def business_factor(obj: dict) -> float:
    """x1.5 for sensitive data and x1.5 for a production workload, read from resource tags."""
    tags = {str(k).lower(): str(v).lower() for k, v in (obj.get("tags") or {}).items()}
    factor = 1
    if tags.get("dataclassification") in SENSITIVE_CLASSES:
        factor *= BUSINESS_MULTIPLIER
    if tags.get("environment") == "production":
        factor *= BUSINESS_MULTIPLIER
    return factor


def attachment_factor(obj: dict, rule_id: str) -> float:
    """x2 when an NSG is attached (7.1, 7.2) or a custom role is assigned (5.4)."""
    field = ATTACHMENT_RULES.get(rule_id)
    return ATTACHMENT_MULTIPLIER if field and (obj.get(field) or 0) > 0 else 1


def _business_note(factor: float) -> str:
    return "" if factor == 1 else f" x business {factor:g}"


def is_reachable(account: dict) -> bool:
    props = account.get("properties") or {}
    pna = str(props.get("publicNetworkAccess") or "").lower()
    acl = str((props.get("networkAcls") or {}).get("defaultAction") or "").lower()
    return pna == "enabled" and acl == "allow"


def score_findings(
    findings: list[Finding],
    snapshot: list[dict],
    weights: dict[str, Weight] = WEIGHTS,
    multiplier: float = CONTEXT_MULTIPLIER,
) -> list[ScoredFinding]:
    """Score FAIL findings and return them sorted from highest to lowest risk."""
    accounts = {a["logical_name"]: a for a in snapshot}
    failed: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        if f.status == FAIL:
            failed[f.account].add(f.rule_id)

    scored = []
    for f in findings:
        if f.status != FAIL:
            continue
        w = weights[f.rule_id]
        reachable = is_reachable(accounts[f.account])
        others = failed[f.account] - {f.rule_id}
        context = 1
        if w.network_dependent and reachable:
            context = multiplier
        elif f.rule_id == REACH_RULE and any(weights[r].network_dependent for r in others):
            context = multiplier
        business = business_factor(accounts[f.account])
        score = w.impact * w.exploitability * context
        if business != 1:
            score *= business
        rationale = f"impact {w.impact} x exploitability {w.exploitability} x context {context}" + _business_note(business)
        scored.append(ScoredFinding(f.account, f.rule_id, score, reachable, rationale))
    return sorted(scored, key=lambda s: (-s.score, s.account, s.rule_id))


def competition_ranks(scores: list[float]) -> list[int]:
    """Standard competition ranking ("1, 1, 3") for scores sorted high to low: ties share a rank."""
    ranks: list[int] = []
    previous = None
    for position, score in enumerate(scores, start=1):
        ranks.append(ranks[-1] if ranks and score == previous else position)
        previous = score
    return ranks


# Network/IAM extension weights (decision D091), same scale as D048. Context defaults to 1
# (lab NSGs unattached, custom roles unassigned); attachment and assignment factors added in D097.
EXT_WEIGHTS: dict[str, Weight] = {
    "7.1": Weight(3, 2, False),  # RDP from the Internet: remote administrative access; T1021.001
    "7.2": Weight(3, 2, False),  # SSH from the Internet: remote administrative access; T1021.004
    "5.4": Weight(3, 1, False),  # wildcard subscription role: full control once assigned; T1078.004
}


def _rank_order(s: ScoredFinding) -> tuple:
    return (-s.score, s.account, s.rule_id)


def score_ext(findings: list[Finding], weights: dict[str, Weight] = EXT_WEIGHTS,
              objects: list[dict] | None = None) -> list[ScoredFinding]:
    """Score network/IAM FAIL findings and return them highest risk first.

    Without objects, context is 1 (D091). With objects, attachment/assignment and business
    tags are applied (D097); an absent field leaves its factor at 1.
    """
    by_name = {o["logical_name"]: o for o in objects or []}
    scored = []
    for f in findings:
        if f.status != FAIL:
            continue
        w = weights[f.rule_id]
        obj = by_name.get(f.account, {})
        context = attachment_factor(obj, f.rule_id)
        business = business_factor(obj)
        score = w.impact * w.exploitability * context
        if business != 1:
            score *= business
        rationale = f"impact {w.impact} x exploitability {w.exploitability} x context {context}" + _business_note(business)
        scored.append(ScoredFinding(f.account, f.rule_id, score, context > 1, rationale))
    return sorted(scored, key=_rank_order)


def combine(*ranked_lists: list[ScoredFinding]) -> list[ScoredFinding]:
    """Merge scored lists from different categories into one list, highest risk first."""
    return sorted((s for lst in ranked_lists for s in lst), key=_rank_order)
