"""Compatibility helpers for ``m.push_rules`` account data.

Dendrite versions before 2022-12 omitted empty ``pattern`` values while
serializing push-rule ``event_match`` conditions. Continuwuity uses Ruma,
which requires a string ``pattern`` on those conditions and on every
``content`` push rule. Migration uses the normalization and validation
helpers in this module.
"""

from __future__ import annotations

import copy
from typing import Any

from .encoding import SEP


PUSH_RULES_EVENT_TYPE = "m.push_rules"
RULE_KINDS = ("override", "content", "room", "sender", "underride")


def localpart_from_user_id(user_id: str | None) -> str:
    if not isinstance(user_id, str) or not user_id.startswith("@"):
        return ""
    localpart, separator, _server_name = user_id[1:].partition(":")
    return localpart if separator else ""


def account_data_event_type(key: bytes) -> bytes:
    return key.rsplit(SEP, 1)[-1]


def account_data_user_id(key: bytes) -> str | None:
    parts = key.split(SEP)
    if len(parts) < 2:
        return None
    try:
        user_id = parts[1].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return user_id if user_id.startswith("@") else None


def _rule_label(kind: str, index: int, rule: dict[str, Any]) -> str:
    rule_id = rule.get("rule_id")
    if isinstance(rule_id, str) and rule_id:
        return f"global.{kind}[{index}] ({rule_id})"
    return f"global.{kind}[{index}]"


def normalize_push_rules_content(
    content: Any,
    user_id: str | None = None,
) -> tuple[Any, list[str]]:
    """Return a Continuwuity-compatible copy and human-readable changes.

    Normalization is deliberately limited to structural compatibility fixes.
    Existing rule ordering, actions, conditions and values are preserved.
    """

    changes: list[str] = []
    if not isinstance(content, dict):
        return content, changes
    global_rules = content.get("global")
    if not isinstance(global_rules, dict):
        return content, changes

    normalized = copy.deepcopy(content)
    ruleset = normalized["global"]
    localpart = localpart_from_user_id(user_id)

    for kind in RULE_KINDS:
        rules = ruleset.get(kind)
        if not isinstance(rules, list):
            continue
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            label = _rule_label(kind, index, rule)
            rule_id = rule.get("rule_id")

            if kind == "content":
                # Old Dendrite content rules sometimes carried a legacy
                # event_match condition that was ignored while evaluating
                # content rules. Ruma's PatternedPushRule has no conditions
                # field, so dropping it also drops its missing pattern.
                if "conditions" in rule:
                    rule.pop("conditions", None)
                    changes.append(f"{label}: removed legacy conditions")

                if not isinstance(rule.get("pattern"), str):
                    if (
                        rule_id
                        in (".m.rule.contains_user_name", ".m.rules.contains_user_name")
                        and localpart
                    ):
                        rule["pattern"] = localpart
                        changes.append(
                            f"{label}: added missing pattern {localpart!r}"
                        )
                    else:
                        rule["pattern"] = ""
                        changes.append(f"{label}: added missing pattern ''")
                continue

            conditions = rule.get("conditions")
            if not isinstance(conditions, list):
                continue
            for condition_index, condition in enumerate(conditions):
                if not isinstance(condition, dict):
                    continue
                if condition.get("kind") != "event_match":
                    continue
                if not isinstance(condition.get("pattern"), str):
                    condition["pattern"] = ""
                    changes.append(
                        f"{label}: condition[{condition_index}] added missing pattern ''"
                    )

    return normalized, changes


def validate_push_rules_content(content: Any) -> list[str]:
    """Return validation errors that would make Ruma reject ``content``."""

    errors: list[str] = []
    if not isinstance(content, dict):
        return ["push rules content is not a JSON object"]
    global_rules = content.get("global")
    if not isinstance(global_rules, dict):
        return ["missing or invalid global ruleset"]

    for kind in RULE_KINDS:
        rules = global_rules.get(kind)
        if rules is None:
            continue
        if not isinstance(rules, list):
            errors.append(f"global.{kind} is not a list")
            continue
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"global.{kind}[{index}] is not an object")
                continue
            label = _rule_label(kind, index, rule)
            if not isinstance(rule.get("rule_id"), str) or not rule.get("rule_id"):
                errors.append(f"{label}: missing required string field 'rule_id'")
            if not isinstance(rule.get("default"), bool):
                errors.append(f"{label}: missing required boolean field 'default'")
            if not isinstance(rule.get("enabled"), bool):
                errors.append(f"{label}: missing required boolean field 'enabled'")
            if not isinstance(rule.get("actions"), list):
                errors.append(f"{label}: missing required list field 'actions'")

            if kind == "content":
                if not isinstance(rule.get("pattern"), str):
                    errors.append(
                        f"{label}: missing required string field 'pattern'"
                    )
                continue

            conditions = rule.get("conditions")
            if conditions is None:
                continue
            if not isinstance(conditions, list):
                errors.append(f"{label}: conditions is not a list")
                continue
            for condition_index, condition in enumerate(conditions):
                if not isinstance(condition, dict):
                    errors.append(
                        f"{label}: condition[{condition_index}] is not an object"
                    )
                    continue
                condition_kind = condition.get("kind")
                if not isinstance(condition_kind, str) or not condition_kind:
                    errors.append(
                        f"{label}: condition[{condition_index}] missing field 'kind'"
                    )
                    continue
                if condition_kind == "event_match":
                    if not isinstance(condition.get("key"), str):
                        errors.append(
                            f"{label}: condition[{condition_index}] "
                            "missing required string field 'key'"
                        )
                    if not isinstance(condition.get("pattern"), str):
                        errors.append(
                            f"{label}: condition[{condition_index}] "
                            "missing required string field 'pattern'"
                        )
                elif condition_kind == "room_member_count":
                    if not isinstance(condition.get("is"), str):
                        errors.append(
                            f"{label}: condition[{condition_index}] "
                            "missing required string field 'is'"
                        )
                elif condition_kind == "sender_notification_permission":
                    if not isinstance(condition.get("key"), str):
                        errors.append(
                            f"{label}: condition[{condition_index}] "
                            "missing required string field 'key'"
                        )

    return errors
