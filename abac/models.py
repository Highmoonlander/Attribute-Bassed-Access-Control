from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

@dataclass
class Rule:
    id: str
    name: str
    effect: str  # permit or deny
    subject: Dict[str, Any] = field(default_factory=dict)
    resource: Dict[str, Any] = field(default_factory=dict)
    actions: List[str] = field(default_factory=list)
    description: Optional[str] = None

@dataclass
class PolicyGroup:
    id: str
    name: str
    rules: List[Rule] = field(default_factory=list)

@dataclass
class CollectionPolicy:
    collection_name: str
    policies: List[str] = field(default_factory=list)

@dataclass
class AccessRequest:
    subject: Dict[str, Any]
    resource: Dict[str, Any]
    action: str
    collection: Optional[str] = None
    environment: Dict[str, Any] = field(default_factory=dict)

@dataclass
class EvaluationResult:
    decision: str  # permit, deny, not_applicable
    policy_id: Optional[str] = None
    reason: Optional[str] = None

class AccessDenied(Exception):
    pass
