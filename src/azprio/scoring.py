"""Risk scoring for CIS storage findings (model chosen in decision D048).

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
        score = w.impact * w.exploitability * context
        rationale = f"impact {w.impact} x exploitability {w.exploitability} x context {context}"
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
