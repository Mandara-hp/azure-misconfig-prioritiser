"""Apply every registered rule to every account snapshot."""

from dataclasses import dataclass

from azprio.rules import RULES


@dataclass(frozen=True)
class Finding:
    account: str
    rule_id: str
    status: str
    observed: str


def evaluate(accounts: list[dict]) -> list[Finding]:
    """Return one Finding per (account, rule) pair."""
    return [Finding(a["logical_name"], rule.rule_id, *rule.check(a)) for a in accounts for rule in RULES]
