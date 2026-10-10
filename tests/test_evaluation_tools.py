"""Tests for the evaluation tooling behind every reported number (tools/score.py, tools/rank_eval.py)."""

import csv
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SEEDED = [("stanon", "9.3.8"), ("stpubnet", "9.3.2.2"), ("stsharedkey", "9.3.1.3"), ("stnohttps", "9.3.4"),
          ("sttls", "9.3.6"), ("stxtenant", "9.3.7"), ("stnosoft", "9.2.1")]
FIELDS = ["run_id", "tool", "check_id", "account", "status", "severity", "join_method"]


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rank_eval = load("rank_eval")


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def row(account: str, check: str, status: str = "FAIL", severity: str = "") -> dict:
    return {"run_id": "t", "tool": "t", "check_id": check, "account": account,
            "status": status, "severity": severity, "join_method": "tag"}


# Effort: expected position of the last priority item, ties read in random order.
def test_effort_flat_list_matches_protocol_value():
    items = {(f"a{i}", "r"): 1.0 for i in range(13)}
    priority = {(f"a{i}", "r") for i in range(7)}
    e, covered = rank_eval.effort(items, priority)
    assert e == pytest.approx(12.25)
    assert covered == 7


def test_effort_block_of_only_priority_items_ends_at_block_end():
    items = {(f"a{i}", "r"): 1.0 for i in range(5)}
    assert rank_eval.effort(items, set(items))[0] == pytest.approx(5)


def test_effort_strict_order_gives_exact_position():
    items = {("a", "r"): 3.0, ("b", "r"): 2.0, ("c", "r"): 1.0}
    assert rank_eval.effort(items, {("b", "r")})[0] == pytest.approx(2)


def test_effort_reports_partial_coverage():
    e, covered = rank_eval.effort({("a", "r"): 2.0}, {("a", "r"), ("z", "r")})
    assert e == pytest.approx(1)
    assert covered == 1


# Concordance: the six cases defined in ranking_protocol.md.
@pytest.mark.parametrize(
    ("dominant", "dominated", "expected"),
    [(2.0, 1.0, 1.0), (1.0, 1.0, 0.5), (1.0, 2.0, 0.0), (None, 1.0, 0.0), (1.0, None, 1.0), (None, None, 0.0)],
)
def test_concordance_scoring_rules(dominant, dominated, expected):
    items = {}
    if dominant is not None:
        items[("A", "r")] = dominant
    if dominated is not None:
        items[("B", "r")] = dominated
    pairs = [{"rule_id": "r", "dominant": "A", "dominated": "B"}]
    assert rank_eval.concordance(items, pairs)[0] == expected


def test_tool_items_maps_checks_and_keeps_unmapped(tmp_path):
    norm, mapping = tmp_path / "n.csv", tmp_path / "m.csv"
    write_csv(norm, FIELDS, [row("A", "c1", severity="High"), row("A", "c9", severity="Low"),
                             row("B", "c1", status="PASS", severity="High")])
    write_csv(mapping, ["rule_id", "check_id"], [{"rule_id": "r1", "check_id": "c1"}])
    items = rank_eval.tool_items(norm, mapping, "check_id", numeric=False)
    assert items == {("A", "r1"): 3.0, ("A", "other:c9"): 1.0}


# score.py end to end on synthetic findings (identity mapping, frozen v1 register).
def run_score(tmp_path: Path, rows: list[dict]) -> str:
    norm = tmp_path / "x_normalized.csv"
    write_csv(norm, FIELDS, rows)
    cmd = [sys.executable, str(ROOT / "tools" / "score.py"), str(norm),
           str(ROOT / "evaluation" / "mapping_azprio.csv"), "check_id"]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines()[1]


def test_score_perfect_detection(tmp_path):
    assert run_score(tmp_path, [row(a, r) for a, r in SEEDED]).startswith("TP=7 FP=0 FN=0 TN=49")


def test_score_counts_one_miss_and_one_false_positive(tmp_path):
    rows = [row(a, r) for a, r in SEEDED[1:]] + [row("stclean", "9.3.8")]
    assert run_score(tmp_path, rows).startswith("TP=6 FP=1 FN=1 TN=48")


def test_score_never_counts_unmapped_checks_as_false_positives(tmp_path):
    rows = [row(a, r) for a, r in SEEDED] + [row("stclean", "some_unmapped_check")]
    assert run_score(tmp_path, rows).startswith("TP=7 FP=0 FN=0 TN=49")
