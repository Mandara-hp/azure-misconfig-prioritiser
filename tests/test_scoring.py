"""Offline tests for the scoring model (D048), driven by the frozen registers."""

import csv
import random
from pathlib import Path

from azprio.evaluate import evaluate
from azprio.scoring import WEIGHTS, Weight, competition_ranks, is_reachable, score_findings

GT = Path(__file__).resolve().parents[1] / "groundtruth"
BOOLS = {"true": True, "false": False}


def read(name: str) -> list[dict]:
    with (GT / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def snapshot_from_registers() -> list[dict]:
    """Build snapshots of all 11 lab accounts from register expected values (no Azure)."""
    accounts: dict[str, dict] = {}
    for row in read("register.csv") + read("register_ranking.csv"):
        acct = accounts.setdefault(row["account"], {
            "name": row["account"], "logical_name": row["account"],
            "properties": {}, "blob": {}, "container_count": 1,
        })
        value = BOOLS.get(row["expected_value"], row["expected_value"])
        if row["property_checked"] == "deleteRetentionPolicy.enabled":
            acct["blob"]["deleteRetentionPolicy"] = {"enabled": value, "days": 7 if value else None}
        else:
            acct["properties"][row["property_checked"]] = value
    for acct in accounts.values():
        public = acct["properties"].get("publicNetworkAccess") == "Enabled"
        acct["properties"]["networkAcls"] = {"defaultAction": "Allow" if public else "Deny"}
    return list(accounts.values())


def scores(weights=WEIGHTS, multiplier=2) -> dict[tuple[str, str], float]:
    snap = snapshot_from_registers()
    return {(s.account, s.rule_id): s.score for s in score_findings(evaluate(snap), snap, weights, multiplier)}


def test_lab_scores_match_weight_table():
    expected = {
        ("stpubanon", "9.3.8"): 12, ("stpubkey", "9.3.1.3"): 12,
        ("stpubanon", "9.3.2.2"): 8, ("stpubkey", "9.3.2.2"): 8, ("stpubhttp", "9.3.2.2"): 8,
        ("stanon", "9.3.8"): 6, ("stsharedkey", "9.3.1.3"): 6,
        ("stpubnet", "9.3.2.2"): 4, ("stpubhttp", "9.3.4"): 4,
        ("stnohttps", "9.3.4"): 2, ("sttls", "9.3.6"): 2, ("stxtenant", "9.3.7"): 2, ("stnosoft", "9.2.1"): 2,
    }
    assert scores() == expected


def test_only_seeded_findings_are_scored():
    seeded = {(r["account"], r["rule_id"]) for r in read("register.csv") + read("register_ranking.csv")
              if r["expected_state"] == "non_compliant"}
    assert set(scores()) == seeded


def test_all_dominance_pairs_strictly_ordered_with_chosen_weights():
    s = scores()
    for p in read("dominance_pairs.csv"):
        assert s[(p["dominant"], p["rule_id"])] > s[(p["dominated"], p["rule_id"])], p


def test_dominance_holds_for_random_positive_weights():
    """Structural claim: dominance holds for any positive weights and any multiplier > 1."""
    rng = random.Random(2026)
    pairs = read("dominance_pairs.csv")
    for _ in range(1000):
        weights = {r: Weight(rng.uniform(0.1, 10), rng.uniform(0.1, 10), w.network_dependent)
                   for r, w in WEIGHTS.items()}
        s = scores(weights, rng.uniform(1.01, 5))
        for p in pairs:
            assert s[(p["dominant"], p["rule_id"])] > s[(p["dominated"], p["rule_id"])], p


def acct(public_access: str, default_action: str) -> dict:
    return {"properties": {"publicNetworkAccess": public_access, "networkAcls": {"defaultAction": default_action}}}


def test_reachable_requires_public_access_and_allow_rule():
    assert is_reachable(acct("Enabled", "Allow"))
    assert not is_reachable(acct("Enabled", "Deny"))
    assert not is_reachable(acct("Disabled", "Allow"))


def test_competition_ranks_share_rank_on_ties():
    assert competition_ranks([12, 12, 8, 8, 8, 6]) == [1, 1, 3, 3, 3, 6]


def test_lab_rank_positions():
    snap = snapshot_from_registers()
    ranked = score_findings(evaluate(snap), snap)
    assert competition_ranks([s.score for s in ranked]) == [1, 1, 3, 3, 3, 6, 6, 8, 8, 10, 10, 10, 10]
