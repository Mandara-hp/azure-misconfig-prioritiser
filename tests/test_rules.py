"""Offline unit tests for the CIS storage rules (no Azure access)."""

import csv
from pathlib import Path

import pytest

from azprio.evaluate import evaluate
from azprio.rules import FAIL, NOT_APPLICABLE, PASS, RULES

RULES_CSV = Path(__file__).resolve().parents[1] / "groundtruth" / "rules.csv"


def compliant() -> dict:
    """A fully compliant account snapshot, mirroring the Bicep baseline."""
    return {
        "name": "stcleanexample",
        "logical_name": "stclean",
        "properties": {
            "allowBlobPublicAccess": False,
            "publicNetworkAccess": "Disabled",
            "allowSharedKeyAccess": False,
            "supportsHttpsTrafficOnly": True,
            "minimumTlsVersion": "TLS1_2",
            "allowCrossTenantReplication": False,
        },
        "blob": {
            "deleteRetentionPolicy": {"enabled": True, "days": 7},
            "containerDeleteRetentionPolicy": {"enabled": True, "days": 7},
        },
        "container_count": 1,
    }


def statuses(account: dict) -> dict[str, str]:
    return {f.rule_id: f.status for f in evaluate([account])}


def test_rule_ids_match_frozen_ground_truth():
    with RULES_CSV.open(newline="", encoding="utf-8") as f:
        active = {r["rule_id"] for r in csv.DictReader(f) if r["status"] == "active"}
    assert {r.rule_id for r in RULES} == active


def test_compliant_baseline_passes_every_rule():
    assert set(statuses(compliant()).values()) == {PASS}


# One seeded defect per rule, mirroring lab/main.bicep.
SEEDED = [
    ("9.3.8", lambda a: a["properties"].update(allowBlobPublicAccess=True)),
    ("9.3.2.2", lambda a: a["properties"].update(publicNetworkAccess="Enabled")),
    ("9.3.1.3", lambda a: a["properties"].update(allowSharedKeyAccess=True)),
    ("9.3.4", lambda a: a["properties"].update(supportsHttpsTrafficOnly=False)),
    ("9.3.6", lambda a: a["properties"].update(minimumTlsVersion="TLS1_0")),
    ("9.3.7", lambda a: a["properties"].update(allowCrossTenantReplication=True)),
    ("9.2.1", lambda a: a["blob"].update(deleteRetentionPolicy={"enabled": False})),
]


@pytest.mark.parametrize(("rule_id", "mutate"), SEEDED, ids=[s[0] for s in SEEDED])
def test_single_defect_fails_exactly_its_rule(rule_id, mutate):
    account = compliant()
    mutate(account)
    got = statuses(account)
    assert got[rule_id] == FAIL
    assert all(status == PASS for rid, status in got.items() if rid != rule_id)


@pytest.mark.parametrize("key", list(compliant()["properties"]))
def test_unset_property_fails_exactly_one_rule(key):
    account = compliant()
    del account["properties"][key]
    assert list(statuses(account).values()).count(FAIL) == 1


def test_blob_soft_delete_enabled_without_days_fails():
    account = compliant()
    account["blob"]["deleteRetentionPolicy"] = {"enabled": True}
    assert statuses(account)["9.2.1"] == FAIL


def test_container_soft_delete_off_does_not_affect_9_2_1():
    """Inverse of the Prowler defect (D028/D031): 9.2.1 must read blob, not container, soft delete."""
    account = compliant()
    account["blob"]["containerDeleteRetentionPolicy"] = {"enabled": False}
    assert statuses(account)["9.2.1"] == PASS


def test_missing_blob_service_fails_9_2_1():
    account = compliant()
    account["blob"] = None
    assert statuses(account)["9.2.1"] == FAIL


def test_no_containers_makes_9_2_1_not_applicable():
    account = compliant()
    account["container_count"] = 0
    assert statuses(account)["9.2.1"] == NOT_APPLICABLE


def test_tls_1_3_passes():
    account = compliant()
    account["properties"]["minimumTlsVersion"] = "TLS1_3"
    assert statuses(account)["9.3.6"] == PASS


def test_string_comparison_is_case_insensitive():
    account = compliant()
    account["properties"]["publicNetworkAccess"] = "disabled"
    assert statuses(account)["9.3.2.2"] == PASS
