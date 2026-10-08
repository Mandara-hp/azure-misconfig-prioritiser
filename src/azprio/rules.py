"""CIS Microsoft Azure Foundations Benchmark v6.0.0 storage rules as pure functions.

Each rule receives an account snapshot built from the Azure SDK's ``as_dict()``
output (ARM wire-format property names, identical to rules.csv and the Bicep
template) and returns ``(status, observed)``.

Semantics (decisions D011, D038):
- A setting passes only if it explicitly holds the compliant value. Unset (None)
  fails, because each CIS audit procedure requires the value to be returned.
- 9.3.6 accepts TLS1_2 or TLS1_3 (CIS requires at least 1.2); any other value fails.
- 9.2.1 applies only to accounts with at least one blob container (CIS audit
  scope); it requires blob soft delete enabled AND a retention period set.
"""

from collections.abc import Callable
from dataclasses import dataclass

PASS, FAIL, NOT_APPLICABLE = "PASS", "FAIL", "NOT_APPLICABLE"
Result = tuple[str, str]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    check: Callable[[dict], Result]


def _props(account: dict) -> dict:
    return account.get("properties") or {}


def _equals(key: str, expected: bool | str) -> Callable[[dict], Result]:
    """Pass only if the property explicitly equals the expected value."""

    def check(account: dict) -> Result:
        value = _props(account).get(key)
        if isinstance(expected, str):
            ok = isinstance(value, str) and value.lower() == expected.lower()
        else:
            ok = value is expected
        return (PASS if ok else FAIL), repr(value)

    return check


_TLS_ACCEPTED = {"tls1_2", "tls1_3"}


def _minimum_tls(account: dict) -> Result:
    value = _props(account).get("minimumTlsVersion")
    ok = isinstance(value, str) and value.lower() in _TLS_ACCEPTED
    return (PASS if ok else FAIL), repr(value)


def _blob_soft_delete(account: dict) -> Result:
    if account.get("container_count") == 0:
        return NOT_APPLICABLE, "no blob containers"
    policy = (account.get("blob") or {}).get("deleteRetentionPolicy") or {}
    enabled, days = policy.get("enabled"), policy.get("days")
    ok = enabled is True and days is not None
    return (PASS if ok else FAIL), f"enabled={enabled!r} days={days!r}"


RULES: tuple[Rule, ...] = (
    Rule("9.3.8", "Allow Blob Anonymous Access disabled", _equals("allowBlobPublicAccess", False)),
    Rule("9.3.2.2", "Public Network Access disabled", _equals("publicNetworkAccess", "Disabled")),
    Rule("9.3.1.3", "Storage account key (Shared Key) access disabled", _equals("allowSharedKeyAccess", False)),
    Rule("9.3.4", "Secure transfer required enabled", _equals("supportsHttpsTrafficOnly", True)),
    Rule("9.3.6", "Minimum TLS version 1.2 or higher", _minimum_tls),
    Rule("9.3.7", "Cross Tenant Replication not enabled", _equals("allowCrossTenantReplication", False)),
    Rule("9.2.1", "Blob soft delete enabled with retention set", _blob_soft_delete),
)
