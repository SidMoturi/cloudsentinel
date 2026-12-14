"""Condition compiler: turns a Condition object into Rego expressions.

This is the core of the YAML-to-Rego translation. A policy's `condition` describes
what makes a resource FAIL (i.e. become a violation). We compile that into Rego
statements that hold true exactly when the resource violates the policy.

Key idea about how Rego rules work: inside a rule body, every statement is implicitly
ANDed, and a statement that's "undefined" makes the whole body fail. We lean on that:
  - all_of -> emit each sub-condition as consecutive statements (implicit AND)
  - any_of -> emit a helper rule with multiple bodies (Rego ORs across rule bodies)
  - none_of -> wrap each sub-condition in `not`

Each resource being evaluated is referred to by a Rego variable, by default `resource`.
A `path` like "configuration.public_access_block" compiles to "resource.configuration.public_access_block".
"""

from __future__ import annotations

from cloudsentinel.engine.models import Check, Condition, ExistsCheck, Operator, VALUELESS_OPERATORS


class CompiledCondition:
    """The Rego fragments produced for one condition.

    - statements: lines that go directly into a rule body (ANDed together).
    - helpers: standalone helper rules (used for any_of / exists) that the
      statements reference. These get emitted at package scope.
    """

    def __init__(self, statements: list[str], helpers: list[str]):
        self.statements = statements
        self.helpers = helpers


class ConditionCompiler:
    """Compiles a Condition into Rego. One instance per policy compile, because
    it generates unique helper-rule names to avoid collisions."""

    def __init__(self, policy_id: str):
        # Sanitize the policy id into something usable in a Rego identifier.
        self.prefix = "p_" + policy_id.lower().replace(".", "_").replace("-", "_")
        self._helper_counter = 0
        self._iter_counter = 0

    def _next_helper_name(self) -> str:
        self._helper_counter += 1
        return f"{self.prefix}_h{self._helper_counter}"

    def _next_iter_var(self) -> str:
        """A unique loop variable name for each exists, so nested exists don't
        collide. First level gets item1, nested gets item2, etc."""
        self._iter_counter += 1
        return f"item{self._iter_counter}"

    def compile(self, condition: Condition, var: str = "resource") -> CompiledCondition:
        """Compile a condition against a given Rego variable name."""
        kind = condition.kind()
        if kind == "check":
            return self._compile_check(condition.check, var)
        if kind == "exists":
            return self._compile_exists(condition.exists, var)
        if kind == "all_of":
            return self._compile_all_of(condition.all_of, var)
        if kind == "any_of":
            return self._compile_any_of(condition.any_of, var)
        if kind == "none_of":
            return self._compile_none_of(condition.none_of, var)
        raise ValueError(f"Unknown condition kind: {kind}")

    # ---- single check -------------------------------------------------------

    def _compile_check(self, check: Check, var: str) -> CompiledCondition:
        ref = self._path_to_ref(check.path, var)
        op = check.operator
        statements = self._operator_statements(ref, op, check.value)
        return CompiledCondition(statements=statements, helpers=[])

    def _operator_statements(self, ref: str, op: Operator, value) -> list[str]:
        """Map one operator + path + value into one or more Rego statements."""
        if op == Operator.equals:
            return [f"{ref} == {self._lit(value)}"]
        if op == Operator.not_equals:
            return [f"{ref} != {self._lit(value)}"]
        if op == Operator.is_true:
            return [f"{ref} == true"]
        if op == Operator.is_false:
            return [f"{ref} == false"]
        if op == Operator.is_null:
            # In Rego, a missing key is "undefined", not null. We treat both the
            # JSON null value and an absent field as "is_null". `not ref` catches
            # the undefined/false-y case; checking == null catches explicit null.
            # Using a helper keeps this readable; here we accept explicit null.
            return [f"{ref} == null"]
        if op == Operator.is_not_null:
            return [f"{ref} != null"]
        if op == Operator.contains:
            return [f"{self._lit(value)} in {ref}"]
        if op == Operator.not_contains:
            return [f"not {self._lit(value)} in {ref}"]
        if op == Operator.greater_than:
            return [f"{ref} > {self._lit(value)}"]
        if op == Operator.greater_than_or_equal:
            return [f"{ref} >= {self._lit(value)}"]
        if op == Operator.less_than:
            return [f"{ref} < {self._lit(value)}"]
        if op == Operator.less_than_or_equal:
            return [f"{ref} <= {self._lit(value)}"]
        raise ValueError(f"Unsupported operator: {op}")

    # ---- all_of: implicit AND ----------------------------------------------

    def _compile_all_of(self, conditions: list[Condition], var: str) -> CompiledCondition:
        statements: list[str] = []
        helpers: list[str] = []
        for cond in conditions:
            compiled = self.compile(cond, var)
            statements.extend(compiled.statements)
            helpers.extend(compiled.helpers)
        return CompiledCondition(statements=statements, helpers=helpers)

    # ---- any_of: OR via multiple helper rule bodies -------------------------

    def _compile_any_of(self, conditions: list[Condition], var: str) -> CompiledCondition:
        """Rego ORs by defining the same rule with multiple bodies. We emit a
        helper rule with one body per sub-condition, then the caller's statement
        calls that helper with the current variable.

        The helper takes a parameter `x` and compiles all sub-conditions against
        `x`, so it works correctly regardless of whether the caller passes a
        top-level `resource` or an `item` from inside an exists block. The call
        site passes the actual variable in scope (`var`)."""
        helper_name = self._next_helper_name()
        helpers: list[str] = []

        for cond in conditions:
            compiled = self.compile(cond, "x")
            helpers.extend(compiled.helpers)
            body = "\n".join(f"\t{s}" for s in compiled.statements)
            helpers.append(f"{helper_name}(x) if {{\n{body}\n}}")

        return CompiledCondition(statements=[f"{helper_name}({var})"], helpers=helpers)

    # ---- none_of: negate each ----------------------------------------------

    def _compile_none_of(self, conditions: list[Condition], var: str) -> CompiledCondition:
        """none_of means none of the sub-conditions may hold. We compile an
        any_of helper (true if ANY hold) and negate it: `not H(resource)`."""
        any_compiled = self._compile_any_of(conditions, var)
        # any_compiled.statements is a single `H(var)` call; negate it.
        negated = [f"not {stmt}" for stmt in any_compiled.statements]
        return CompiledCondition(statements=negated, helpers=any_compiled.helpers)

    # ---- exists: "some element of an array matches where" -------------------

    def _compile_exists(self, exists: ExistsCheck, var: str) -> CompiledCondition:
        """Compile to a helper rule that iterates the array and applies `where`
        to each element. True if any element matches.

        The helper takes a neutral parameter `scope` (the object holding the
        array), so it works whether called with a top-level resource or a nested
        element. The loop variable is uniquely named (item1, item2, ...) so that
        nested exists never collide. `where` is compiled against that unique
        loop variable.
        """
        helper_name = self._next_helper_name()
        iter_var = self._next_iter_var()

        # The array lives on the helper's parameter, `scope`.
        array_ref = self._path_to_ref(exists.path, "scope")

        # Each element is bound to the unique iter_var; compile `where` against it.
        inner = self.compile(exists.where, iter_var)
        body_lines = [f"\tsome {iter_var} in {array_ref}"]
        body_lines.extend(f"\t{s}" for s in inner.statements)
        body = "\n".join(body_lines)

        helpers = list(inner.helpers)
        helpers.append(f"{helper_name}(scope) if {{\n{body}\n}}")
        return CompiledCondition(statements=[f"{helper_name}({var})"], helpers=helpers)

    # ---- helpers ------------------------------------------------------------

    def _path_to_ref(self, path: str, var: str) -> str:
        """Turn a dotted path into a Rego reference rooted at `var`.

        "configuration.public_access_block.BlockPublicAcls"
          -> resource.configuration.public_access_block.BlockPublicAcls

        When var is "item" (inside an exists block), a bare path like "open_to_world"
        becomes "item.open_to_world".
        """
        return f"{var}.{path}" if path else var

    def _lit(self, value) -> str:
        """Render a Python value as a Rego literal."""
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        if value is None:
            return "null"
        # string
        escaped = str(value).replace('"', '\\"')
        return f'"{escaped}"'
