"""Data-minimisation test for the collector (decision D042): only whitelisted fields are kept."""

from azprio.collect import ACCOUNT_KEYS, _minimal_account


def test_collector_keeps_only_whitelisted_fields():
    raw = {key: "value" for key in ACCOUNT_KEYS}
    raw["primaryEndpoints"] = {"blob": "https://example.blob.core.windows.net/"}
    raw["privateEndpointConnections"] = [{"id": "/subscriptions/00000000/resourceGroups/rg/x"}]
    raw["networkAcls"] = {"defaultAction": "Deny", "ipRules": [{"value": "203.0.113.7"}]}
    kept = _minimal_account(raw)
    assert set(kept) == set(ACCOUNT_KEYS) | {"networkAcls"}
    assert kept["networkAcls"] == {"defaultAction": "Deny"}
    assert "/subscriptions/" not in str(kept)
    assert "203.0.113.7" not in str(kept)
