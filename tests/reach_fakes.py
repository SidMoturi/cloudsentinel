"""A stand-in for AWS's policy simulator, which moto doesn't have."""

from __future__ import annotations

import fnmatch

from cloudsentinel.reach.account import Account
from cloudsentinel.reach.simulator import ALLOWED, EXPLICIT_DENY, IMPLICIT_DENY, Evaluation


class FakeSimulator:
    """Answers like iam:SimulatePrincipalPolicy, from the principal's own policies. A statement with a condition is
    allowed with its keys missing, as AWS does when no context is given."""

    def __init__(self, account: Account):
        self.account = account
        self.asked: list[tuple[str, list[str], list[str]]] = []

    def principal(self, arn):
        return self.account.users.get(arn) or self.account.roles.get(arn)

    def decide(self, arn: str, action: str, resource: str) -> Evaluation:
        """A Deny anywhere wins. Then an Allow without a condition. Then one with a condition, with its keys missing."""
        allowed_by, missing = None, []
        for policy in self.principal(arn).policies:
            for statement in (policy.document or {}).get("Statement", []):
                actions = statement.get("Action", [])
                actions = [actions] if isinstance(actions, str) else actions
                resources = statement.get("Resource", [])
                resources = [resources] if isinstance(resources, str) else resources
                if not any(fnmatch.fnmatchcase(action.lower(), pattern.lower()) for pattern in actions):
                    continue
                if not any(fnmatch.fnmatchcase(resource, pattern) for pattern in resources):
                    continue
                if statement["Effect"] == "Deny":
                    return Evaluation(action, resource, EXPLICIT_DENY)
                if "Condition" in statement:
                    missing += [key for test in statement["Condition"].values() for key in test]
                elif allowed_by is None:
                    allowed_by = policy.label
        if allowed_by:
            return Evaluation(action, resource, ALLOWED, matched=(allowed_by,))
        if missing:
            return Evaluation(action, resource, ALLOWED, tuple(missing))
        return Evaluation(action, resource, IMPLICIT_DENY)

    def ask(self, principal_arn, actions, resources):
        self.asked.append((principal_arn, actions, resources))
        return [self.decide(principal_arn, action, resource) for action in actions for resource in resources]
