"""Network/IAM risk weights and the combined ranking (decision D091)."""

import csv
import json
from pathlib import Path

from azprio.evaluate import Finding, evaluate
from azprio.rules import FAIL
from azprio.rules_ext import RULES_EXT
from azprio.scoring import EXT_WEIGHTS, WEIGHTS, ScoredFinding, combine, score_ext, score_findings

FROZEN = Path(__file__).resolve().parents[1] / "results" / "azprio"
RUN = "20261009T145947Z_azprio"


def test_every_extension_rule_has_a_weight():
    assert {r.rule_id for r in RULES_EXT} == set(EXT_WEIGHTS)


def test_extension_weights_match_d091():
    assert {k: w.impact * w.exploitability for k, w in EXT_WEIGHTS.items()} == {"7.1": 6, "7.2": 6, "5.4": 3}
    assert not any(w.network_dependent for w in EXT_WEIGHTS.values())


def test_score_ext_scores_fail_findings_only():
    findings = [Finding("nsg-a", "7.1", FAIL, "x"), Finding("nsg-a", "7.2", "PASS", "x"),
                Finding("role-a", "5.4", FAIL, "x")]
    scored = score_ext(findings)
    assert [(s.account, s.rule_id, s.score) for s in scored] == [("nsg-a", "7.1", 6), ("role-a", "5.4", 3)]
    assert all(not s.reachable and s.rationale.endswith("context 1") for s in scored)


def test_combine_orders_across_categories():
    storage = [ScoredFinding("st1", "9.3.8", 12, True, ""), ScoredFinding("st2", "9.3.4", 2, False, "")]
    ext = [ScoredFinding("nsg-a", "7.1", 6, False, ""), ScoredFinding("role-a", "5.4", 3, False, "")]
    assert [s.score for s in combine(storage, ext)] == [12, 6, 3, 2]


def test_storage_weights_unchanged_from_d048():
    expected = {"9.3.8": (3, 2, True), "9.3.1.3": (3, 2, True), "9.3.2.2": (2, 2, False),
                "9.3.4": (2, 1, True), "9.3.6": (2, 1, True), "9.3.7": (2, 1, False), "9.2.1": (2, 1, False)}
    assert {k: (w.impact, w.exploitability, w.network_dependent) for k, w in WEIGHTS.items()} == expected


def test_frozen_storage_ranking_reproduced():
    snapshot = json.loads((FROZEN / f"{RUN}_snapshot.json").read_text(encoding="utf-8"))["accounts"]
    with (FROZEN / f"{RUN}_ranked.csv").open(encoding="utf-8") as f:
        frozen = [(r["account"], r["rule_id"], float(r["score"])) for r in csv.DictReader(f)]
    ranked = combine(score_findings(evaluate(snapshot), snapshot))
    assert [(s.account, s.rule_id, float(s.score)) for s in ranked] == frozen
