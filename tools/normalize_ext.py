"""Normalise extension raw outputs (azprio, Prowler, Defender primary + secondary) into the findings schema.

Writes results/ext/<run>_<tool>_normalized.csv (run_id, tool, check_id, account, status, severity,
join_method). Keeps only objects named in groundtruth/register_ext.csv; no subscription/tenant IDs written.
Defender primary: assessments on NSGs/role definitions (check_id = displayName). Secondary: policy a451c1ef
states (check_id = policy GUID; NonCompliant -> FAIL, Compliant -> PASS); role GUIDs joined to role names.
Storage normalisers are left unchanged (results-v1). Decision D077.

Usage: python tools/normalize_ext.py --azprio raw/ext/azprio_<run>/findings_ext.csv
         --prowler raw/ext/prowler/prowler_ext_<run>.ocsf.json --defender raw/ext/defender_<run>
"""

import argparse
import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "ext"
FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]
POLICY = "a451c1ef-c6ca-483d-87ed-f49761e3ffb5"
OBJ = re.compile(r"/(?:networksecuritygroups|roledefinitions)/([^/]+)", re.I)


def run_id(path: Path) -> str:
    return re.sub(r"[^0-9TZ]", "", re.search(r"\d{4}-?\d{2}-?\d{2}T\d{6}Z", str(path))[0])


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def register_accounts() -> set[str]:
    with (ROOT / "groundtruth" / "register_ext.csv").open(newline="", encoding="utf-8") as f:
        return {r["account"] for r in csv.DictReader(f)}


def write(tool: str, run: str, rows: list[dict]) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{run}_{tool}_normalized.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows({"run_id": run, "tool": tool, **r} for r in rows)
    fails = sum(r["status"] == "FAIL" for r in rows)
    print(f"{tool}: {len(rows)} rows, {fails} FAIL -> {path.relative_to(ROOT)}")


def azprio(path: Path, keep: set[str]) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return [{"check_id": r["rule_id"], "account": r["account"], "status": r["status"],
                 "severity": "", "join_method": "name"} for r in csv.DictReader(f) if r["account"] in keep]


def prowler(path: Path, keep: set[str]) -> list[dict]:
    rows = []
    for f in load(path):
        for res in f.get("resources") or []:
            if res.get("name") in keep:
                rows.append({"check_id": (f.get("metadata") or {}).get("event_code"), "account": res["name"],
                             "status": f.get("status_code"), "severity": f.get("severity") or "",
                             "join_method": "name"})
    return rows


def defender(folder: Path, keep: set[str]) -> tuple[list[dict], list[dict]]:
    names = {r["name"].lower(): r["roleName"] for r in load(folder / "custom_roles.json")}
    primary = []
    for a in load(folder / "assessments.json"):
        rd = a.get("resourceDetails") or {}
        m = OBJ.search(rd.get("Id") or rd.get("id") or a.get("id") or "")
        acct = names.get(m[1].lower(), m[1]) if m else None
        if acct in keep:
            code = str((a.get("status") or {}).get("code", "")).lower()
            primary.append({"check_id": a.get("displayName"), "account": acct,
                            "status": {"healthy": "PASS", "unhealthy": "FAIL"}.get(code, code),
                            "severity": "", "join_method": "name"})
    secondary = []
    for s in load(folder / f"policy_states_{POLICY[:8]}.json"):
        acct = names.get((s.get("resourceId") or "").rsplit("/", 1)[-1].lower())
        if acct in keep:
            state = s.get("complianceState")
            secondary.append({"check_id": POLICY, "account": acct,
                              "status": {"NonCompliant": "FAIL", "Compliant": "PASS"}.get(state, state),
                              "severity": "", "join_method": "role GUID -> roleName"})
    return primary, secondary


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--azprio", type=Path, required=True)
    p.add_argument("--prowler", type=Path, required=True)
    p.add_argument("--defender", type=Path, required=True)
    a = p.parse_args()
    keep = register_accounts()
    write("azprio", run_id(a.azprio), azprio(a.azprio, keep))
    write("prowler", run_id(a.prowler), prowler(a.prowler, keep))
    primary, secondary = defender(a.defender, keep)
    write("defender", run_id(a.defender), primary)
    write("defender-policy", run_id(a.defender), secondary)


if __name__ == "__main__":
    main()
