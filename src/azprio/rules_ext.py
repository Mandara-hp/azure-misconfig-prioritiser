"""CIS v6.0.0 network (7.1, 7.2) and identity (5.4) rules as pure functions (decision D073).

Snapshots come from collect_ext.py:
  nsg:  {"logical_name", "object_type": "nsg", "rules": [{access, direction, protocol, destinationPortRange,
         destinationPortRanges, sourceAddressPrefix, sourceAddressPrefixes, name}]}
  role: {"logical_name", "object_type": "role", "actions": [...], "scope_kinds": ["subscription", ...]}
7.1/7.2 follow the CIS audit query: Allow + Inbound, protocol TCP or *, destination port equal to, a range
including, "*" or empty; source "*", "0.0.0.0", "Internet", "Any" or ending in "/0". Singular fields are used
when set, otherwise the plural lists.
5.4: FAIL if the actions contain exactly "*" and an assignable scope is a subscription.
"""

from collections.abc import Callable
from dataclasses import dataclass

from azprio.evaluate import Finding
from azprio.rules import FAIL, PASS

INTERNET_SOURCES = {"*", "0.0.0.0", "internet", "any"}
Result = tuple[str, str]


def _values(rule: dict, singular: str, plural: str) -> list[str]:
    one = rule.get(singular)
    if one not in (None, ""):
        return [str(one)]
    return [str(v) for v in (rule.get(plural) or [])] or [""]


def _port_matches(spec: str, port: int) -> bool:
    spec = spec.strip()
    if spec in ("*", ""):
        return True
    if "-" in spec:
        low, high = spec.split("-", 1)
        return int(low) <= port <= int(high)
    return spec == str(port)


def _internet_source(source: str) -> bool:
    s = source.strip().lower()
    return s in INTERNET_SOURCES or s.endswith("/0")


def _exposing_rules(nsg: dict, port: int) -> list[str]:
    hits = []
    for r in nsg.get("rules") or []:
        if str(r.get("access")).lower() != "allow" or str(r.get("direction")).lower() != "inbound":
            continue
        if str(r.get("protocol")).lower() not in ("tcp", "*"):
            continue
        ports = _values(r, "destinationPortRange", "destinationPortRanges")
        sources = _values(r, "sourceAddressPrefix", "sourceAddressPrefixes")
        if any(_port_matches(p, port) for p in ports) and any(_internet_source(s) for s in sources):
            hits.append(str(r.get("name")))
    return hits


def _internet_port(port: int) -> Callable[[dict], Result]:
    def check(nsg: dict) -> Result:
        hits = _exposing_rules(nsg, port)
        return (FAIL, f"exposing rules: {hits}") if hits else (PASS, "no Internet-exposed rule")

    return check


def _custom_admin_role(role: dict) -> Result:
    star = "*" in (role.get("actions") or [])
    subscription = "subscription" in (role.get("scope_kinds") or [])
    return (FAIL if star and subscription else PASS), f"actions_star={star} subscription_scope={subscription}"


@dataclass(frozen=True)
class RuleExt:
    rule_id: str
    object_type: str
    title: str
    check: Callable[[dict], Result]


RULES_EXT: tuple[RuleExt, ...] = (
    RuleExt("7.1", "nsg", "RDP access from the Internet restricted", _internet_port(3389)),
    RuleExt("7.2", "nsg", "SSH access from the Internet restricted", _internet_port(22)),
    RuleExt("5.4", "role", "No custom subscription administrator roles", _custom_admin_role),
)


def evaluate_ext(objects: list[dict]) -> list[Finding]:
    """One Finding per (object, applicable rule)."""
    return [Finding(o["logical_name"], r.rule_id, *r.check(o))
            for o in objects for r in RULES_EXT if r.object_type == o["object_type"]]
