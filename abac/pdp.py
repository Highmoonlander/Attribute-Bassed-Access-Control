from __future__ import annotations
from typing import Any, Dict, Iterable, List, Optional
from .models import AccessRequest, EvaluationResult, Rule

CLEARANCE_RANKS = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "secret": 3,
    "top-secret": 4,
}

class PolicyDecisionPoint:
    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = list(rules)

    def evaluate(self, request: AccessRequest) -> EvaluationResult:
        applicable: List[EvaluationResult] = []
        for rule in self.rules:
            if self._matches_policy(request, rule):
                applicable.append(EvaluationResult(decision=rule.effect, policy_id=rule.id, reason=f"Matched rule {rule.id}"))
        if any(result.decision == "deny" for result in applicable):
            deny = next(result for result in applicable if result.decision == "deny")
            return deny
        if any(result.decision == "permit" for result in applicable):
            permit = next(result for result in applicable if result.decision == "permit")
            return permit
        return EvaluationResult(decision="not_applicable", reason="No policy matched")

    def _matches_policy(self, request: AccessRequest, rule: Rule) -> bool:
        if rule.actions and not self._match_action(request.action, rule.actions):
            return False
        return (
            self._match_attributes(request, request.subject, rule.subject)
            and self._match_attributes(request, request.resource, rule.resource)
        )

    def _match_action(self, action: str, allowed_actions: List[str]) -> bool:
        return action in allowed_actions

    def _match_attributes(self, request: AccessRequest, attributes: Dict[str, Any], conditions: Dict[str, Any]) -> bool:
        if not conditions:
            return True
        for key, expected in conditions.items():
            actual = attributes.get(key)
            if isinstance(expected, dict):
                if not self._match_operator(request, actual, expected):
                    return False
            else:
                if actual != expected:
                    return False
        return True

    def _match_operator(self, request: AccessRequest, actual: Any, expression: Dict[str, Any]) -> bool:
        for operator, expected in expression.items():
            if operator == "eq":
                if actual != expected:
                    return False
            elif operator == "neq":
                if actual == expected:
                    return False
            elif operator == "in":
                if actual not in expected:
                    return False
            elif operator == "not_in":
                if actual in expected:
                    return False
            elif operator == "contains":
                if not isinstance(actual, (list, set, tuple)) or expected not in actual:
                    return False
            elif operator == "eq_attribute":
                compare_value = self._resolve_reference(request, expected)
                if actual != compare_value:
                    return False
            elif operator == "neq_attribute":
                compare_value = self._resolve_reference(request, expected)
                if actual == compare_value:
                    return False
            elif operator == "any":
                if not isinstance(actual, (list, set, tuple)) or not any(item in expected for item in actual):
                    return False
            elif operator == "all":
                if not isinstance(actual, (list, set, tuple)) or not all(item in actual for item in expected):
                    return False
            elif operator in ("gte", "lte"):
                if not self._match_order(actual, expected, operator):
                    return False
            else:
                return False
        return True

    def _resolve_reference(self, request: AccessRequest, reference: str) -> Any:
        if isinstance(reference, str) and reference.startswith("subject."):
            return request.subject.get(reference.split(".", 1)[1])
        if isinstance(reference, str) and reference.startswith("resource."):
            return request.resource.get(reference.split(".", 1)[1])
        return reference

    def _match_order(self, actual: Any, expected: Any, operator: str) -> bool:
        if actual is None:
            return False
        actual_rank = self._rank_value(actual)
        expected_rank = self._rank_value(expected)
        if actual_rank is None or expected_rank is None:
            try:
                if operator == "gte":
                    return actual >= expected
                return actual <= expected
            except TypeError:
                return False
        if operator == "gte":
            return actual_rank >= expected_rank
        return actual_rank <= expected_rank

    def _rank_value(self, value: Any) -> Optional[int]:
        if isinstance(value, str) and value in CLEARANCE_RANKS:
            return CLEARANCE_RANKS[value]
        if isinstance(value, str) and value.isdigit():
            return int(value)
        if isinstance(value, (int, float)):
            return int(value)
        return None
