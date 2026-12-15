"""Evaluate Sigma rules (parsed by pySigma) against single network events.

pySigma parses and validates the YAML and resolves the `condition` into a tree of
ConditionAND / ConditionOR / ConditionNOT / ConditionFieldEqualsValueExpression nodes.
pySigma itself only *converts* rules to backend queries (Splunk, Elastic, ...); it has no
in-memory matcher, so this module walks that tree directly. Supported value types:
strings with wildcards and modifiers (contains/startswith/endswith), numbers, CIDR, null,
and regular expressions. That covers every rule in rules/sigma/.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaCIDRExpression,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
)

from app.detection.events import Detection, NetEvent

log = logging.getLogger(__name__)

_LEVEL_TO_SEVERITY = {
    "informational": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


@dataclass
class LoadedRule:
    rule: SigmaRule
    tree: Any
    techniques: list[str] = field(default_factory=list)

    @property
    def rule_id(self) -> str:
        return f"sigma:{self.rule.id}" if self.rule.id else f"sigma:{self.rule.title}"


def _value_matches(value: Any, actual: Any) -> bool:
    if isinstance(value, SigmaNull):
        return actual is None
    if actual is None:
        return False
    if isinstance(value, SigmaNumber):
        try:
            return float(actual) == float(value.number)
        except (TypeError, ValueError):
            return False
    if isinstance(value, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(actual)) in value.network
        except ValueError:
            return False
    if isinstance(value, SigmaRegularExpression):
        return _compiled(value, str(value.regexp), 0).search(str(actual)) is not None
    if isinstance(value, SigmaString):
        # Sigma string matching is case-insensitive by specification.
        pattern = str(value.to_regex().regexp)
        return (
            _compiled(value, pattern, re.IGNORECASE | re.DOTALL).fullmatch(str(actual)) is not None
        )
    return str(value) == str(actual)


_REGEX_CACHE: dict[int, re.Pattern[str]] = {}


def _compiled(value: Any, pattern: str, flags: int) -> re.Pattern[str]:
    # Rule objects live for the whole process, so caching by identity is safe and fast.
    key = id(value)
    if key not in _REGEX_CACHE:
        _REGEX_CACHE[key] = re.compile(pattern, flags)
    return _REGEX_CACHE[key]


def evaluate(node: Any, record: dict[str, Any]) -> bool:
    if isinstance(node, ConditionAND):
        return all(evaluate(a, record) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(a, record) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], record)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _value_matches(node.value, record.get(node.field))
    raise ValueError(f"Unsupported Sigma condition node: {type(node).__name__}")


def load_rules(directory: Path) -> list[LoadedRule]:
    rules: list[LoadedRule] = []
    for path in sorted(directory.glob("*.yml")):
        try:
            rule = SigmaRule.from_yaml(path.read_text(encoding="utf-8"))
            tree = rule.detection.parsed_condition[0].parsed
            techniques = [
                t.name.upper()
                for t in rule.tags
                if t.namespace == "attack" and t.name.lower().startswith("t")
            ]
            rules.append(LoadedRule(rule=rule, tree=tree, techniques=techniques))
        except Exception as exc:  # a broken rule must not stop the others
            log.warning("Skipping invalid Sigma rule %s: %s", path.name, exc)
    return rules


def run_sigma(events: list[NetEvent], rules: list[LoadedRule]) -> list[Detection]:
    """Match each event against each rule; aggregate hits per (rule, src, dst, port)."""
    hits: dict[tuple[Any, ...], Detection] = {}
    for ev in events:
        record = ev.as_record()
        for lr in rules:
            if not evaluate(lr.tree, record):
                continue
            key = (lr.rule_id, ev.src_ip, ev.dst_ip, ev.dst_port)
            if key in hits:
                hits[key].details["matched_events"] += 1
                continue
            level = lr.rule.level.name.lower() if lr.rule.level else "medium"
            hits[key] = Detection(
                rule_id=lr.rule_id,
                title=lr.rule.title,
                severity=_LEVEL_TO_SEVERITY.get(level, "medium"),
                engine="sigma",
                src_ip=ev.src_ip,
                dst_ip=ev.dst_ip,
                dst_port=ev.dst_port,
                transport=ev.transport,
                techniques=list(lr.techniques),
                description=(lr.rule.description or "").strip(),
                first_seen=ev.ts,
                details={"matched_events": 1},
            )
    return list(hits.values())
