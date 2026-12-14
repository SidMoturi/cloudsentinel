"""Policy models.

These represent a policy after it's been parsed from YAML. The compiler turns
these objects into Rego. Keeping the parsed form as typed Python objects (rather
than passing raw dicts around) means the compiler and validator can rely on a
known shape, and mistakes in a policy file get caught at load time with a clear
error rather than producing broken Rego.

The structure mirrors docs/policy_schema.md exactly.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class Operator(str, Enum):
    """The comparison operators a condition check can use.

    Kept deliberately small (per the design decision in policy_schema.md): this
    set covers ~90% of real policies. Anything more complex drops to raw Rego.
    """

    equals = "equals"
    not_equals = "not_equals"
    is_null = "is_null"
    is_not_null = "is_not_null"
    is_true = "is_true"
    is_false = "is_false"
    contains = "contains"
    not_contains = "not_contains"
    greater_than = "greater_than"
    greater_than_or_equal = "greater_than_or_equal"
    less_than = "less_than"
    less_than_or_equal = "less_than_or_equal"


# Operators that don't take a value (they test the field itself, not a comparison).
VALUELESS_OPERATORS = {
    Operator.is_null,
    Operator.is_not_null,
    Operator.is_true,
    Operator.is_false,
}


class Check(BaseModel):
    """A single comparison: does `path` satisfy `operator` (against `value`)?

    Example: {path: configuration.publicly_accessible, operator: is_true}
    """

    path: str
    operator: Operator
    value: Any = None


class ExistsCheck(BaseModel):
    """An array check: does any element of the array at `path` match `where`?

    Used for things like "any ingress rule open to the world on port 22".
    `where` is itself a condition evaluated against each array element.
    """

    path: str
    where: "Condition"


class Condition(BaseModel):
    """A condition is exactly one of:
      - a single check
      - a single exists-check
      - a boolean combination: any_of / all_of / none_of (each a list of conditions)

    Only one field should be set. The compiler dispatches on whichever is present.
    """

    check: Check | None = None
    exists: ExistsCheck | None = None
    any_of: list["Condition"] | None = None
    all_of: list["Condition"] | None = None
    none_of: list["Condition"] | None = None

    def kind(self) -> str:
        """Return which kind of condition this is, for the compiler to dispatch on."""
        set_fields = [
            name
            for name in ("check", "exists", "any_of", "all_of", "none_of")
            if getattr(self, name) is not None
        ]
        if len(set_fields) != 1:
            raise ValueError(
                f"A condition must have exactly one of check/exists/any_of/all_of/none_of, "
                f"found: {set_fields or 'none'}"
            )
        return set_fields[0]


class Compliance(BaseModel):
    cis_aws: str | None = None
    nist: str | None = None


class Policy(BaseModel):
    """A complete policy, parsed from one YAML file."""

    id: str
    title: str
    description: str
    severity: Severity
    resource_type: str | list[str]  # one type, or several that share the same check
    condition: Condition
    remediation: str
    auto_remediable: bool = False
    group_findings: bool = False
    compliance: Compliance | None = None
    mission_context: str | None = None


class Finding(BaseModel):
    """A single policy violation detected in a scan.

    Deliberately lean (see docs/data_model.md): it holds references and the
    facts known at detection time, but does NOT embed the policy's metadata
    (title, remediation) or a copy of the resource. The display layer joins
    policy metadata by policy_id, and resolves the resource via snapshot_id +
    resource_id. This keeps a single source of truth.
    """

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    snapshot_id: str
    resource_id: str
    policy_id: str
    severity: Severity
    risk_score: int | None = None  # populated by the scorer
    risk_breakdown: list[str] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# Resolve forward references (Condition referencing itself, ExistsCheck referencing Condition).
ExistsCheck.model_rebuild()
Condition.model_rebuild()
