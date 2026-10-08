"""Collect a minimal, plain-data snapshot of storage accounts via the Azure SDK (read-only).

Uses the SDK's as_dict() wire format, so keys are ARM property names (decision D038).
Only whitelisted fields are kept (data minimisation): the raw payload also contains
endpoint URLs and resource IDs that embed the subscription ID, which must not be stored.
"""

from azure.identity import DefaultAzureCredential
from azure.mgmt.storage import StorageManagementClient

ACCOUNT_KEYS = (
    "allowBlobPublicAccess",
    "publicNetworkAccess",
    "allowSharedKeyAccess",
    "supportsHttpsTrafficOnly",
    "minimumTlsVersion",
    "allowCrossTenantReplication",
)
BLOB_KEYS = ("deleteRetentionPolicy", "containerDeleteRetentionPolicy")


def _minimal_account(props: dict) -> dict:
    kept = {k: props.get(k) for k in ACCOUNT_KEYS}
    kept["networkAcls"] = {"defaultAction": (props.get("networkAcls") or {}).get("defaultAction")}
    return kept


def collect_storage(subscription_id: str, resource_group: str, credential=None) -> list[dict]:
    """Return one snapshot dict per storage account in the resource group."""
    client = StorageManagementClient(credential or DefaultAzureCredential(), subscription_id)
    snapshot = []
    for acct in client.storage_accounts.list_by_resource_group(resource_group):
        tag = (acct.tags or {}).get("logicalName")
        blob = client.blob_services.get_service_properties(resource_group, acct.name).as_dict()
        blob_props = blob.get("properties") or {}
        snapshot.append(
            {
                "name": acct.name,
                "logical_name": tag or acct.name,
                "join_method": "tag" if tag else "name",
                "properties": _minimal_account(acct.as_dict().get("properties") or {}),
                "blob": {k: blob_props.get(k) for k in BLOB_KEYS},
                "container_count": sum(1 for _ in client.blob_containers.list(resource_group, acct.name)),
            }
        )
    return sorted(snapshot, key=lambda a: a["logical_name"])
