from __future__ import annotations
from typing import Iterable, List, Optional
from .models import AccessDenied, AccessRequest, EvaluationResult, PolicyGroup, Rule
from .pep import PolicyEnforcementPoint
from .pip import PolicyInformationPoint
from .pdp import PolicyDecisionPoint

class PolicyAdministrationPoint:
    def __init__(self) -> None:
        self.pip = PolicyInformationPoint()
        self._pdp = PolicyDecisionPoint([])
        self.pep = PolicyEnforcementPoint(self._pdp)

    def _refresh_pdp(self, rules: Optional[Iterable[Rule]] = None) -> None:
        if rules is None:
            rules = self.pip.list_rules()
        self._pdp = PolicyDecisionPoint(rules)
        self.pep = PolicyEnforcementPoint(self._pdp)

    def create_rule(self, rule: Rule, group_id: str) -> Rule:
        created = self.pip.create_rule(rule, group_id=group_id)
        self._refresh_pdp()
        return created

    def update_rule(self, rule_id: str, **changes) -> Optional[Rule]:
        rule = self.pip.update_rule(rule_id, **changes)
        self._refresh_pdp()
        return rule

    def delete_rule(self, rule_id: str) -> bool:
        deleted = self.pip.delete_rule(rule_id)
        if deleted:
            self._refresh_pdp()
        return deleted

    def list_rules(self) -> List[Rule]:
        return self.pip.list_rules()

    def create_policy_group(self, group: PolicyGroup) -> PolicyGroup:
        return self.pip.create_policy_group(group)

    def add_rule_to_group(self, group_id: str, rule_id: str) -> bool:
        return self.pip.add_rule_to_group(group_id, rule_id)

    def create_collection_policy(self, collection_name: str, policy_ids: Iterable[str] = ()) -> None:
        self.pip.create_collection_policy(collection_name, policy_ids)

    def add_policy_to_collection(self, collection_name: str, policy_id: str) -> bool:
        return self.pip.add_policy_to_collection(collection_name, policy_id)

    def get_collection_policy(self, collection_name: str):
        return self.pip.get_collection_policy(collection_name)

    def get_rules_for_collection(self, collection_name: str) -> List[Rule]:
        return self.pip.get_rules_for_collection(collection_name)

    def evaluate(self, request: AccessRequest) -> EvaluationResult:
        if request.collection:
            collection_rules = self.get_rules_for_collection(request.collection)
            pdp = PolicyDecisionPoint(collection_rules)
            return pdp.evaluate(request)
        return self._pdp.evaluate(request)

    def enforce(self, request: AccessRequest) -> bool:
        if request.collection:
            collection_rules = self.get_rules_for_collection(request.collection)
            pdp = PolicyDecisionPoint(collection_rules)
            pep = PolicyEnforcementPoint(pdp)
            return pep.enforce(request)
        return self.pep.enforce(request)

    def evaluate_over_resources(self, subject: dict, resource: dict, action: str, collection: Optional[str] = None, environment: Optional[dict] = None) -> EvaluationResult:
        request = AccessRequest(subject=subject, resource=resource, action=action, collection=collection, environment=environment or {})
        return self.evaluate(request)

    def enforce_over_resources(self, subject: dict, resource: dict, action: str, collection: Optional[str] = None, environment: Optional[dict] = None) -> bool:
        request = AccessRequest(subject=subject, resource=resource, action=action, collection=collection, environment=environment or {})
        return self.enforce(request)
