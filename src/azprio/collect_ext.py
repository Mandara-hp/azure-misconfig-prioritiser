"""Collect minimal snapshots of NSGs (resource group) and custom roles (subscription), read-only.

Network SDK as_dict(): rule fields nested under "properties" (camelCase). Authorization SDK as_dict(): flat
snake_case. Only whitelisted fields are kept; assignable scopes are reduced to their kind, so no subscription
ID is stored (data minimisation, D042).
"""

import re

from azure.identity import DefaultAzureCredential
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.network import NetworkManagementClient

RULE_KEYS = ("access", "direction", "protocol", "destinationPortRange", "destinationPortRanges",
             "sourceAddressPrefix", "sourceAddressPrefixes")


def scope_kind(scope: str) -> str:
    s = scope.lower().rstrip("/")
    if re.fullmatch(r"/subscriptions/[^/]+", s):
        return "subscription"
    if re.fullmatch(r"/subscriptions/[^/]+/resourcegroups/[^/]+", s):
        return "resource_group"
    if s.startswith("/providers/microsoft.management/managementgroups/"):
        return "management_group"
    return "root" if s == "" else "other"


def minimal_nsg(d: dict) -> dict:
    props = d.get("properties") or {}
    rules = []
    for r in props.get("securityRules") or []:
        kept = {k: (r.get("properties") or {}).get(k) for k in RULE_KEYS}
        kept["name"] = r.get("name")
        rules.append(kept)
    name = d.get("name")
    return {"name": name, "logical_name": (d.get("tags") or {}).get("logicalName") or name,
            "object_type": "nsg", "rules": rules,
            "attached": len(props.get("subnets") or []) + len(props.get("networkInterfaces") or [])}


def minimal_role(d: dict) -> dict:
    actions = [a for p in d.get("permissions") or [] for a in (p.get("actions") or [])]
    return {"name": d.get("role_name"), "logical_name": d.get("role_name"), "object_type": "role",
            "actions": actions, "scope_kinds": sorted({scope_kind(s) for s in d.get("assignable_scopes") or []})}


def collect_ext(subscription_id: str, resource_group: str, credential=None) -> list[dict]:
    cred = credential or DefaultAzureCredential()
    net = NetworkManagementClient(cred, subscription_id)
    auth = AuthorizationManagementClient(cred, subscription_id)
    nsgs = [minimal_nsg(n.as_dict()) for n in net.network_security_groups.list(resource_group)]
    roles = [minimal_role(r.as_dict()) for r in auth.role_definitions.list(
        f"/subscriptions/{subscription_id}", filter="type eq 'CustomRole'")]
    return sorted(nsgs + roles, key=lambda o: (o["object_type"], o["logical_name"]))
