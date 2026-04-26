from __future__ import annotations
from .models import AccessDenied, AccessRequest
from .pdp import PolicyDecisionPoint

class PolicyEnforcementPoint:
    def __init__(self, pdp: PolicyDecisionPoint) -> None:
        self.pdp = pdp

    def enforce(self, request: AccessRequest) -> bool:
        result = self.pdp.evaluate(request)
        if result.decision == "permit":
            return True
        raise AccessDenied(f"Access denied for action {request.action}; reason: {result.reason}")
