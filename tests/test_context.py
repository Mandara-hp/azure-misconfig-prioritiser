"""Contextual factors (decision D097): neutral when absent, applied as pre-registered when present."""

from types import SimpleNamespace as F

from azprio.rules import FAIL
from azprio.scoring import attachment_factor, business_factor, score_ext, score_findings

PRIVATE = {"publicNetworkAccess": "Disabled"}


def acct(name, tags=None):
    a = {"logical_name": name, "properties": PRIVATE}
    if tags is not None:
        a["tags"] = tags
    return a


def test_business_factor_neutral_without_tags():
    assert business_factor({}) == 1
    assert business_factor({"tags": {"environment": "dev", "dataClassification": "public"}}) == 1


def test_business_factor_values():
    assert business_factor({"tags": {"dataClassification": "Confidential"}}) == 1.5
    assert business_factor({"tags": {"dataClassification": "restricted"}}) == 1.5
    assert business_factor({"tags": {"environment": "Production"}}) == 1.5
    assert business_factor({"tags": {"environment": "production", "dataClassification": "confidential"}}) == 2.25


def test_attachment_factor():
    assert attachment_factor({"attached": 0}, "7.2") == 1
    assert attachment_factor({"attached": 1}, "7.1") == 2
    assert attachment_factor({"attached": 2}, "7.2") == 2
    assert attachment_factor({"assigned": 1}, "5.4") == 2
    assert attachment_factor({"attached": 1}, "5.4") == 1
    assert attachment_factor({"attached": 1}, "9.3.4") == 1


def test_storage_without_tags_is_unchanged():
    [s] = score_findings([F(account="a", rule_id="9.3.4", status=FAIL)], [acct("a")])
    assert s.score == 2 and isinstance(s.score, int)
    assert s.rationale == "impact 2 x exploitability 1 x context 1"


def test_storage_business_overlay():
    tags = {"environment": "production", "dataClassification": "confidential"}
    [s] = score_findings([F(account="a", rule_id="9.3.4", status=FAIL)], [acct("a", tags)])
    assert s.score == 4.5
    assert s.rationale.endswith("x business 2.25")


def test_ext_without_objects_is_unchanged():
    fs = [F(account="nsg-ssh", rule_id="7.2", status=FAIL), F(account="role", rule_id="5.4", status=FAIL)]
    plain = score_ext(fs)
    with_unattached = score_ext(fs, objects=[{"logical_name": "nsg-ssh", "attached": 0},
                                             {"logical_name": "role"}])
    assert plain == with_unattached
    assert [(s.rule_id, s.score) for s in plain] == [("7.2", 6), ("5.4", 3)]


def test_ext_attached_and_assigned():
    fs = [F(account="nsg-ssh", rule_id="7.2", status=FAIL), F(account="role", rule_id="5.4", status=FAIL)]
    ranked = score_ext(fs, objects=[{"logical_name": "nsg-ssh", "attached": 1},
                                    {"logical_name": "role", "assigned": 1}])
    assert [(s.rule_id, s.score, s.reachable) for s in ranked] == [("7.2", 12, True), ("5.4", 6, True)]
