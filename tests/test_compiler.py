"""Tests for the YAML-to-Rego compiler.

These don't run OPA (it's not available in CI here). Instead they verify the
compiler produces the expected Rego structure. The end-to-end OPA run is done
manually against a real snapshot, and later wired into an integration test once
OPA execution is part of the engine.
"""

import yaml

from cloudsentinel.engine.compiler import compile_policy
from cloudsentinel.engine.models import Check, Condition, Operator, Policy, Severity


def _policy_with_condition(condition: Condition) -> Policy:
    return Policy(
        id="TEST.1",
        title="t",
        description="d",
        severity=Severity.high,
        resource_type="aws.s3.bucket",
        condition=condition,
        remediation="r",
    )


def test_single_check_compiles():
    cond = Condition(check=Check(path="configuration.storage_encrypted", operator=Operator.is_false))
    rego = compile_policy(_policy_with_condition(cond))
    assert "package cloudsentinel.p_test_1" in rego
    assert "resource.configuration.storage_encrypted == false" in rego
    assert 'resource.resource_type == "aws.s3.bucket"' in rego


def test_equals_operator():
    cond = Condition(check=Check(path="configuration.engine", operator=Operator.equals, value="mysql"))
    rego = compile_policy(_policy_with_condition(cond))
    assert 'resource.configuration.engine == "mysql"' in rego


def test_numeric_operator():
    cond = Condition(
        check=Check(path="configuration.backup_retention_days", operator=Operator.less_than, value=7)
    )
    rego = compile_policy(_policy_with_condition(cond))
    assert "resource.configuration.backup_retention_days < 7" in rego


def test_any_of_creates_helper_with_multiple_bodies():
    cond = Condition(
        any_of=[
            Condition(check=Check(path="configuration.a", operator=Operator.is_true)),
            Condition(check=Check(path="configuration.b", operator=Operator.is_true)),
        ]
    )
    rego = compile_policy(_policy_with_condition(cond))
    # Helper called from main rule, passing the current variable
    assert "p_test_1_h1(resource)" in rego
    # Two separate helper bodies (Rego OR), each taking neutral param x
    assert rego.count("p_test_1_h1(x) if {") == 2


def test_exists_iterates_array():
    cond = Condition(
        exists={
            "path": "configuration.ingress_rules",
            "where": Condition(check=Check(path="open_to_world", operator=Operator.is_true)),
        }
    )
    rego = compile_policy(_policy_with_condition(cond))
    # Uniquely-named loop var, helper operates on its `scope` parameter
    assert "some item1 in scope.configuration.ingress_rules" in rego
    assert "item1.open_to_world == true" in rego


def test_real_s3_policy_loads_and_compiles():
    with open("cloudsentinel/policies/s3_1_public_access.yaml") as f:
        data = yaml.safe_load(f)
    policy = Policy(**data)
    rego = compile_policy(policy)
    assert policy.id == "S3.1"
    assert "violations contains v if {" in rego
    # The any_of of 5 checks -> one helper with 5 bodies (neutral param x)
    assert rego.count("p_s3_1_h1(x) if {") == 5


def test_nested_exists_uses_distinct_loop_variables():
    """Regression test: an exists inside an exists must use distinct loop vars
    and thread each helper's scope parameter correctly, or the inner loop
    collides with the outer one."""
    inner = Condition(
        exists={
            "path": "document.Statement",
            "where": Condition(check=Check(path="Effect", operator=Operator.equals, value="Allow")),
        }
    )
    outer = Condition(exists={"path": "configuration.attached_policies", "where": inner})
    rego = compile_policy(_policy_with_condition(outer))

    # Two distinct loop variables, not both "item".
    assert "some item1 in scope.configuration.attached_policies" in rego
    assert "some item2 in scope.document.Statement" in rego
    # The inner helper is called with the outer loop variable.
    assert "item2.Effect == \"Allow\"" in rego


def test_sg5_default_policy_compiles():
    import yaml
    from cloudsentinel.engine.models import Policy
    from cloudsentinel.engine.compiler import compile_policy_standalone
    p = Policy(**yaml.safe_load(open("cloudsentinel/policies/sg_5_default_allows_traffic.yaml")))
    rego = compile_policy_standalone(p)
    assert p.id == "SG.5"
    assert 'resource.name == "default"' in rego
    assert "ingress_rule_count > 0" in rego
    assert "egress_rule_count > 0" in rego
