from __future__ import annotations
from dataclasses import asdict
from typing import Iterable, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import CollectionPolicySQL, PolicyGroupSQL, init_db, get_sessionmaker
from .models import CollectionPolicy, PolicyGroup, Rule


class PolicyInformationPoint:
    def __init__(self) -> None:
        init_db()
        self.SessionLocal = get_sessionmaker()
        # no default policy group or rule group is created automatically

    def _to_rule(self, raw: dict) -> Rule:
        return Rule(**raw)

    def _to_group(self, db_group: PolicyGroupSQL) -> PolicyGroup:
        return PolicyGroup(
            id=db_group.id,
            name=db_group.name,
            rules=[self._to_rule(rule) for rule in (db_group.rules or [])],
        )

    def _to_collection(self, db_collection: CollectionPolicySQL) -> CollectionPolicy:
        return CollectionPolicy(
            collection_name=db_collection.collection_name,
            policies=db_collection.policies or [],
        )

    def _find_rule(self, session: Session, rule_id: str) -> Optional[Rule]:
        for db_group in session.scalars(select(PolicyGroupSQL)).all():
            for raw_rule in db_group.rules or []:
                if raw_rule.get("id") == rule_id:
                    return self._to_rule(raw_rule)
        return None

    def _update_rule_in_containers(self, session: Session, rule: Rule) -> None:
        raw_rule = asdict(rule)
        for db_group in session.scalars(select(PolicyGroupSQL)).all():
            updated = False
            new_rules = []
            for existing in db_group.rules or []:
                if existing.get("id") == rule.id:
                    new_rules.append(raw_rule)
                    updated = True
                else:
                    new_rules.append(existing)
            if updated:
                db_group.rules = new_rules
        # Collection policies store only policy IDs, so no update needed there.

    def _delete_rule_from_containers(self, session: Session, rule_id: str) -> bool:
        deleted = False
        for db_group in session.scalars(select(PolicyGroupSQL)).all():
            original = db_group.rules or []
            db_group.rules = [rule for rule in original if rule.get("id") != rule_id]
            deleted = deleted or len(db_group.rules) != len(original)
        # Collection policies store only policy IDs and do not contain rule bodies.
        return deleted

    def create_rule(self, rule: Rule, group_id: str) -> Rule:
        with self.SessionLocal() as session:
            db_group = session.get(PolicyGroupSQL, group_id)
            if not db_group:
                raise ValueError(f"Policy group {group_id} does not exist")
            rule_list = db_group.rules or []
            rule_list = [existing for existing in rule_list if existing.get("id") != rule.id]
            rule_list.append(asdict(rule))
            db_group.rules = rule_list
            session.commit()
        return rule

    def get_rule(self, rule_id: str) -> Optional[Rule]:
        with self.SessionLocal() as session:
            return self._find_rule(session, rule_id)

    def update_rule(self, rule_id: str, **changes) -> Optional[Rule]:
        with self.SessionLocal() as session:
            rule = self._find_rule(session, rule_id)
            if not rule:
                return None
            for key, value in changes.items():
                if hasattr(rule, key):
                    setattr(rule, key, value)
            self._update_rule_in_containers(session, rule)
            session.commit()
            return rule

    def delete_rule(self, rule_id: str) -> bool:
        with self.SessionLocal() as session:
            deleted = self._delete_rule_from_containers(session, rule_id)
            if deleted:
                session.commit()
            return deleted

    def list_rules(self) -> List[Rule]:
        rules: dict[str, Rule] = {}
        with self.SessionLocal() as session:
            for db_group in session.scalars(select(PolicyGroupSQL)).all():
                for raw_rule in db_group.rules or []:
                    rules[raw_rule["id"]] = self._to_rule(raw_rule)
        return list(rules.values())

    def create_policy_group(self, group: PolicyGroup) -> PolicyGroup:
        with self.SessionLocal() as session:
            db_group = PolicyGroupSQL(id=group.id, name=group.name, rules=[asdict(rule) for rule in group.rules])
            session.add(db_group)
            session.commit()
            return group

    def get_policy_group(self, group_id: str) -> Optional[PolicyGroup]:
        with self.SessionLocal() as session:
            db_group = session.get(PolicyGroupSQL, group_id)
            if not db_group:
                return None
            return self._to_group(db_group)

    def add_rule_to_group(self, group_id: str, rule_id: str) -> bool:
        with self.SessionLocal() as session:
            db_group = session.get(PolicyGroupSQL, group_id)
            rule = self._find_rule(session, rule_id)
            if not db_group or not rule:
                return False
            rule_list = db_group.rules or []
            if not any(existing.get("id") == rule_id for existing in rule_list):
                rule_list.append(asdict(rule))
                db_group.rules = rule_list
                session.commit()
            return True

    def remove_rule_from_group(self, group_id: str, rule_id: str) -> bool:
        with self.SessionLocal() as session:
            db_group = session.get(PolicyGroupSQL, group_id)
            if not db_group:
                return False
            original = db_group.rules or []
            db_group.rules = [rule for rule in original if rule.get("id") != rule_id]
            if len(db_group.rules) != len(original):
                session.commit()
                return True
            return False

    def create_collection_policy(self, collection_name: str, policies: Iterable[str] = ()) -> CollectionPolicy:
        with self.SessionLocal() as session:
            db_collection = CollectionPolicySQL(
                collection_name=collection_name,
                policies=list(policies),
            )
            session.add(db_collection)
            session.commit()
            return self._to_collection(db_collection)

    def get_collection_policy(self, collection_name: str) -> Optional[CollectionPolicy]:
        with self.SessionLocal() as session:
            db_collection = session.get(CollectionPolicySQL, collection_name)
            if not db_collection:
                return None
            return self._to_collection(db_collection)

    def add_policy_to_collection(self, collection_name: str, policy_id: str) -> bool:
        with self.SessionLocal() as session:
            db_collection = session.get(CollectionPolicySQL, collection_name)
            policy_group = session.get(PolicyGroupSQL, policy_id)
            if not db_collection or not policy_group:
                return False
            policies = db_collection.policies or []
            if policy_id not in policies:
                policies.append(policy_id)
                db_collection.policies = policies
                session.commit()
            return True

    def remove_policy_from_collection(self, collection_name: str, policy_id: str) -> bool:
        with self.SessionLocal() as session:
            db_collection = session.get(CollectionPolicySQL, collection_name)
            if not db_collection:
                return False
            original = db_collection.policies or []
            db_collection.policies = [policy for policy in original if policy != policy_id]
            if len(db_collection.policies) != len(original):
                session.commit()
                return True
            return False

    def get_rules_for_collection(self, collection_name: str) -> List[Rule]:
        with self.SessionLocal() as session:
            db_collection = session.get(CollectionPolicySQL, collection_name)
            if not db_collection:
                return []
            rules: List[Rule] = []
            for policy_id in db_collection.policies or []:
                db_group = session.get(PolicyGroupSQL, policy_id)
                if db_group:
                    rules.extend([self._to_rule(rule) for rule in db_group.rules or []])
            return rules

    def get_collection_policies(self) -> List[CollectionPolicy]:
        with self.SessionLocal() as session:
            return [self._to_collection(collection) for collection in session.scalars(select(CollectionPolicySQL)).all()]
