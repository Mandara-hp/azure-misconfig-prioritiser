"""Run azprio's network/IAM extension scan (read-only); save snapshot and findings under raw/ext (D074)."""

import argparse
import csv
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from azprio.collect_ext import collect_ext
from azprio.rules_ext import evaluate_ext


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--resource-group", default="rg-misconfig-lab")
    p.add_argument("--out", default="raw/ext")
    a = p.parse_args()
    sub = subprocess.run(["az", "account", "show", "--query", "id", "-o", "tsv"],
                         capture_output=True, text=True, check=True).stdout.strip()
    objs = collect_ext(sub, a.resource_group)
    attached = [o["logical_name"] for o in objs if o.get("attached")]
    if attached:
        raise SystemExit(f"STOP: attached NSGs found (ethics invariant, D064): {attached}")
    out = Path(a.out) / f"azprio_{datetime.now(UTC).strftime('%Y-%m-%dT%H%M%SZ')}"
    out.mkdir(parents=True)
    (out / "snapshot_ext.json").write_text(json.dumps(objs, indent=1), encoding="utf-8")
    findings = evaluate_ext(objs)
    with (out / "findings_ext.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["account", "rule_id", "status"])
        for x in findings:
            w.writerow([x.account, x.rule_id, x.status])
            print(f"{x.status:4}  {x.rule_id:4}  {x.account}")
    print(f"\n{len(findings)} findings, {sum(x.status == 'FAIL' for x in findings)} FAIL -> {out}")


if __name__ == "__main__":
    main()
