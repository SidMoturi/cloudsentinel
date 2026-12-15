"""AWS's policy simulator: asks what an identity may do, without doing it.

It includes group policies, permission boundaries and organization limits. CloudSentinel doesn't write its own version
of AWS's permission logic: a subtle mistake there would give a false "no".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

ALLOWED, EXPLICIT_DENY, IMPLICIT_DENY = "allowed", "explicitDeny", "implicitDeny"
RESOURCES_PER_CALL = 25  # AWS gives no limit. Small batches keep each answer well under the page size


@dataclass(frozen=True)
class Evaluation:
    action: str
    resource: str
    decision: str  # allowed, explicitDeny or implicitDeny
    missing_context: tuple[str, ...] = ()  # condition values the answer depends on, such as aws:SourceIp
    matched: tuple[str, ...] = field(default_factory=tuple)  # the policies that decided it

    @property
    def is_clear_yes(self) -> bool:
        return self.decision == ALLOWED and not self.missing_context


class Simulator(Protocol):
    def ask(self, principal_arn: str, actions: list[str], resources: list[str]) -> list[Evaluation]: ...


def policy_label(statement: dict) -> str:
    source_type = str(statement.get("SourcePolicyType", ""))
    policy_id = str(statement.get("SourcePolicyId", ""))[:120]
    return f"{'managed' if 'managed' in source_type.lower() else 'inline'} policy '{policy_id}'" if policy_id else source_type


class AwsSimulator:
    """iam:SimulatePrincipalPolicy, through the guarded client."""

    def __init__(self, iam_client):
        self.iam = iam_client

    def ask(self, principal_arn: str, actions: list[str], resources: list[str]) -> list[Evaluation]:
        evaluations = []
        for start in range(0, len(resources), RESOURCES_PER_CALL):
            batch = resources[start:start + RESOURCES_PER_CALL]
            pages = self.iam.get_paginator("simulate_principal_policy").paginate(
                PolicySourceArn=principal_arn, ActionNames=actions, ResourceArns=batch)
            for page in pages:
                for result in page.get("EvaluationResults", []):
                    evaluations.append(Evaluation(
                        action=str(result.get("EvalActionName", "")),
                        resource=str(result.get("EvalResourceName", "")),
                        decision=str(result.get("EvalDecision", IMPLICIT_DENY)),
                        missing_context=tuple(str(key) for key in result.get("MissingContextValues", [])),
                        matched=tuple(dict.fromkeys(policy_label(statement) for statement in result.get("MatchedStatements", []))),
                    ))
        return evaluations
