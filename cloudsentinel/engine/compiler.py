"""Policy compiler: turns a Policy into runnable Rego.

A resource is a violation when:
  - its resource_type matches the policy's resource_type, AND
  - the policy's condition holds.

Two entry points:

  compile_policy_standalone(policy)
      Produces a COMPLETE module in its own package (e.g. cloudsentinel.p_s3_1).
      Used to validate that a single policy compiles cleanly in isolation,
      before we merge it with others.

  compile_policy_rule(policy)
      Produces just the `violations` rule plus helper rules, WITHOUT a package
      line. The runner drops many of these into one shared package
      (cloudsentinel.findings) so a single OPA query returns every violation.

Both share the same underlying logic; the only difference is whether the package
wrapper is included. Helper rule names are already prefixed per-policy
(p_s3_1_h1, ...) so they never collide when many rules share one package.
"""

from __future__ import annotations

from cloudsentinel.engine.condition_compiler import ConditionCompiler
from cloudsentinel.engine.models import Policy

# The package every policy's violations merge into for the bundled run.
SHARED_PACKAGE = "cloudsentinel.findings"


def _type_check(resource_type: str | list[str]) -> str:
    if isinstance(resource_type, str):
        return f'resource.resource_type == "{resource_type}"'
    return "resource.resource_type in {" + ", ".join(f'"{name}"' for name in resource_type) + "}"


def _compile_rule_and_helpers(policy: Policy) -> tuple[str, list[str]]:
    """Compile a policy into (violations_rule, helper_rules). No package line."""
    compiler = ConditionCompiler(policy.id)
    compiled = compiler.compile(policy.condition, var="resource")

    body_lines = [
        "\tsome resource in input.resources",
        f"\t{_type_check(policy.resource_type)}",
    ]
    body_lines.extend(f"\t{s}" for s in compiled.statements)
    body_lines.append(
        "\tv := {"
        '"resource_id": resource.resource_id, '
        f'"policy_id": "{policy.id}", '
        f'"severity": "{policy.severity.value}"'
        "}"
    )
    body = "\n".join(body_lines)
    violations_rule = f"violations contains v if {{\n{body}\n}}"
    return violations_rule, compiled.helpers


def compile_policy_rule(policy: Policy) -> str:
    """Return the violations rule + helpers for this policy, with NO package line.
    Used by the runner to merge many policies into one shared package."""
    rule, helpers = _compile_rule_and_helpers(policy)
    parts = [rule]
    if helpers:
        parts.append("")
        parts.extend(helpers)
    return "\n".join(parts) + "\n"


def compile_policy_standalone(policy: Policy) -> str:
    """Return a complete module in the policy's own package. Used for validating
    one policy in isolation."""
    compiler = ConditionCompiler(policy.id)
    package = f"cloudsentinel.{compiler.prefix}"
    rule, helpers = _compile_rule_and_helpers(policy)
    parts = [f"package {package}", "", rule]
    if helpers:
        parts.append("")
        parts.extend(helpers)
    return "\n".join(parts) + "\n"


def compile_bundle(policies: list[Policy]) -> str:
    """Merge many policies into ONE module under the shared package.

    Every policy's `violations` rule contributes to the same set, so querying
    data.cloudsentinel.findings.violations returns all violations across all
    policies, each already labeled with its policy_id.
    """
    parts = [f"package {SHARED_PACKAGE}", ""]
    for policy in policies:
        rule, helpers = _compile_rule_and_helpers(policy)
        parts.append(f"# --- {policy.id}: {policy.title} ---")
        parts.append(rule)
        if helpers:
            parts.extend(helpers)
        parts.append("")
    return "\n".join(parts) + "\n"


# Backwards-compatible alias: the old name used by existing tests/scripts.
compile_policy = compile_policy_standalone
