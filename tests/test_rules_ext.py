"""Offline tests for the network (7.1, 7.2) and identity (5.4) rules and collector (no Azure access)."""

import csv
from pathlib import Path

import pytest

from azprio.collect_ext import minimal_nsg, minimal_role
from azprio.rules import FAIL, PASS
from azprio.rules_ext import RULES_EXT, evaluate_ext

GT = Path(__file__).resolve().parents[1] / "groundtruth"


def nsg(name="nsg-test", **overrides):
    rule = {"name": "r1", "access": "Allow", "direction": "Inbound", "protocol": "Tcp",
            "destinationPortRange": "3389", "destinationPortRanges": [],
            "sourceAddressPrefix": "*", "sourceAddressPrefixes": []}
    rule.update(overrides)
    return {"name": name, "logical_name": name, "object_type": "nsg", "rules": [rule], "attached": 0}


def role(name="role-test", actions=("*",), scope_kinds=("subscription",)):
    return {"name": name, "logical_name": name, "object_type": "role",
            "actions": list(actions), "scope_kinds": list(scope_kinds)}


def status(obj, rule_id):
    return {f.rule_id: f.status for f in evaluate_ext([obj])}[rule_id]


def test_rule_ids_match_frozen_ground_truth():
    with (GT / "rules_ext.csv").open(newline="", encoding="utf-8") as f:
        active = {r["rule_id"] for r in csv.DictReader(f) if r["status"] == "active"}
    assert {r.rule_id for r in RULES_EXT} == active


@pytest.mark.parametrize(("port", "source", "expected"), [
    ("3389", "*", FAIL), ("3380-3400", "Internet", FAIL), ("*", "0.0.0.0/0", FAIL), ("", "Any", FAIL),
    ("3389", "0.0.0.0", FAIL), ("3390", "*", PASS), ("3389", "10.0.0.0/8", PASS),
    ("3389", "AzureLoadBalancer", PASS),
])
def test_rdp_port_and_source_variants(port, source, expected):
    assert status(nsg(destinationPortRange=port, sourceAddressPrefix=source), "7.1") == expected


@pytest.mark.parametrize(("field", "value", "expected"), [
    ("protocol", "*", FAIL), ("protocol", "Udp", PASS), ("access", "Deny", PASS), ("direction", "Outbound", PASS),
])
def test_protocol_access_direction(field, value, expected):
    assert status(nsg(**{field: value}), "7.1") == expected


def test_plural_destination_ports_are_read():
    obj = nsg(destinationPortRange=None, destinationPortRanges=["443", "22"], sourceAddressPrefix="0.0.0.0/0")
    assert status(obj, "7.2") == FAIL
    assert status(obj, "7.1") == PASS


def test_plural_source_prefixes_are_read():
    obj = nsg(sourceAddressPrefix=None, sourceAddressPrefixes=["10.0.0.0/8", "Internet"])
    assert status(obj, "7.1") == FAIL


@pytest.mark.parametrize(("actions", "scopes", "expected"), [
    (["*"], ["subscription"], FAIL), (["Microsoft.Storage/*"], ["subscription"], PASS),
    (["Microsoft.Storage/storageAccounts/read"], ["subscription"], PASS), (["*"], ["resource_group"], PASS),
])
def test_custom_admin_role(actions, scopes, expected):
    assert status(role(actions=actions, scope_kinds=scopes), "5.4") == expected


def lab():
    """Mirrors lab/ext_network.bicep and lab/ext_iam.bicep."""
    clean = nsg("nsg-clean", sourceAddressPrefix="10.0.0.0/8")
    clean["rules"].append({**clean["rules"][0], "name": "r2", "destinationPortRange": "22"})
    return [
        clean,
        nsg("nsg-rdp", destinationPortRange="3389", sourceAddressPrefix="*"),
        nsg("nsg-rdprange", destinationPortRange="3380-3400", sourceAddressPrefix="Internet"),
        nsg("nsg-ssh", protocol="*", destinationPortRange="22", sourceAddressPrefix="0.0.0.0/0"),
        nsg("nsg-sshmulti", destinationPortRange=None, destinationPortRanges=["443", "22"],
            sourceAddressPrefix="0.0.0.0/0"),
        role("lab-role-wildcard", ["*"]),
        role("lab-role-readonly", ["Microsoft.Storage/storageAccounts/read"]),
        role("lab-role-storagewild", ["Microsoft.Storage/*"]),
    ]


def test_lab_objects_match_frozen_register():
    with (GT / "register_ext.csv").open(newline="", encoding="utf-8") as f:
        expected = {(r["account"], r["rule_id"]): FAIL if r["expected_state"] == "non_compliant" else PASS
                    for r in csv.DictReader(f)}
    assert {(f.account, f.rule_id): f.status for f in evaluate_ext(lab())} == expected


def test_minimal_nsg_keeps_only_whitelisted_fields():
    raw = {"name": "nsg-x", "id": "/subscriptions/0000/x", "etag": "e", "tags": {"logicalName": "nsg-x"},
           "properties": {"provisioningState": "Succeeded", "securityRules": [
               {"name": "r1", "id": "/subscriptions/0000/r1",
                "properties": {"access": "Allow", "priority": 100, "destinationPortRanges": ["22"]}}]}}
    snap = minimal_nsg(raw)
    assert snap["attached"] == 0
    assert set(snap["rules"][0]) == {"name", "access", "direction", "protocol", "destinationPortRange",
                                     "destinationPortRanges", "sourceAddressPrefix", "sourceAddressPrefixes"}
    assert "/subscriptions/" not in str(snap)


def test_minimal_role_reduces_scopes_to_kinds():
    raw = {"role_name": "r", "id": "/subscriptions/0000/providers/x", "permissions": [{"actions": ["*"]}],
           "assignable_scopes": ["/subscriptions/0000", "/subscriptions/0000/resourceGroups/rg1"]}
    snap = minimal_role(raw)
    assert snap["scope_kinds"] == ["resource_group", "subscription"]
    assert snap["actions"] == ["*"]
    assert "/subscriptions/" not in str(snap)
