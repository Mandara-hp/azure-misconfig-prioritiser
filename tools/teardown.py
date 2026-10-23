"""Tear down the lab: resource group rg-misconfig-lab and the 3 subscription-scope custom roles (D087).

Default is a dry run that only lists what would be deleted. --execute deletes after typed confirmation,
then verifies. Roles are deleted only if the name matches exactly, type is CustomRole and there are no
assignments. Deleting the resource group does NOT remove subscription-scope custom roles.

Usage: python tools/teardown.py [--execute]
"""

import json
import subprocess
import sys

RG = "rg-misconfig-lab"
LAB_ROLES = ("lab-role-wildcard", "lab-role-readonly", "lab-role-storagewild")
LAB_SUB_DEPLOYMENTS = ("lab-ext-iam-v1",)


def az(*args: str, check: bool = True):
    r = subprocess.run(["az", *args, "-o", "json"], capture_output=True, text=True)
    if check and r.returncode != 0:
        sys.exit(f"az {' '.join(args[:3])} failed: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


def plan(sub: str) -> tuple[bool, list[dict], list[str]]:
    rg_exists = az("group", "exists", "-n", RG) is True
    resources = az("resource", "list", "-g", RG) if rg_exists else []
    print(f"Resource group {RG}: {'EXISTS' if rg_exists else 'not found'} ({len(resources)} resources)")
    roles = [r for r in az("role", "definition", "list", "--custom-role-only", "true")
             if r.get("roleName") in LAB_ROLES and r.get("roleType") == "CustomRole"]
    assignments = az("role", "assignment", "list", "--all")
    for r in roles:
        n = sum(a.get("roleDefinitionId", "").lower().endswith(r["name"].lower()) for a in assignments)
        print(f"Custom role {r['roleName']}: {n} assignments")
        if n:
            sys.exit("STOP: a lab role has assignments; investigate before deleting anything.")
    deployments = [d["name"] for d in az("deployment", "sub", "list") if d.get("name") in LAB_SUB_DEPLOYMENTS]
    print(f"Subscription deployment records: {deployments or 'none'}")
    return rg_exists, roles, deployments


def main() -> None:
    execute = "--execute" in sys.argv[1:]
    sub = az("account", "show")["id"]
    rg_exists, roles, deployments = plan(sub)
    if not execute:
        print("\nDRY RUN: nothing deleted. Re-run with --execute to delete the items above.")
        return
    if input(f"\nType the resource group name ({RG}) to confirm deletion: ").strip() != RG:
        sys.exit("Confirmation did not match; nothing deleted.")
    for r in roles:
        az("role", "definition", "delete", "--name", r["name"], "--scope", f"/subscriptions/{sub}")
        print(f"Deleted custom role {r['roleName']}")
    for d in deployments:
        az("deployment", "sub", "delete", "-n", d)
        print(f"Deleted subscription deployment record {d}")
    if rg_exists:
        print(f"Deleting {RG} (can take several minutes)...")
        az("group", "delete", "-n", RG, "--yes")
    print("\nVERIFICATION")
    plan(sub)


if __name__ == "__main__":
    main()
