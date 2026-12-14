# CloudSentinel Policy Schema

This is the most important design decision in the project. A policy defines one misconfiguration to detect. The schema is the format security teams write policies in.

The core design principle: **a policy author should never have to write Rego or Python.** They write a YAML file describing what to check, and CloudSentinel compiles it into an OPA query under the hood. This is what makes CloudSentinel usable by a security team, not just by its author. It's also the same separation Wiz offers (their users write rules, they don't touch the engine internals).

## Why YAML compiled to Rego, instead of writing Rego directly

Open Policy Agent and its language Rego are the industry standard for policy-as-code; Wiz and Prisma Cloud both use OPA. So using OPA is the right resume signal and the right engineering choice. But Rego has a real learning curve, and a security analyst who knows AWS cold may not know Rego at all.

So we put a YAML layer on top. The analyst writes intent in YAML. CloudSentinel's engine translates that into Rego and runs it through OPA. The analyst gets approachability; the engine gets OPA's battle-tested evaluation. Everyone wins, and "I designed a declarative policy DSL that compiles to Rego" is a strong thing to say in an interview.

## The schema

Every policy is a YAML file with these fields:

```yaml
id: S3.1
title: S3 bucket should block all public access
description: >
  Buckets without all four public access block settings enabled can be
  exposed to the internet through ACLs or bucket policies.
severity: high
resource_type: aws.s3.bucket

# CIS mapping for compliance credibility
compliance:
  cis_aws: "2.1.5"

# The actual check. 'match' selects resources; 'condition' is what makes them fail.
match:
  resource_type: aws.s3.bucket
condition:
  any_of:
    - path: configuration.public_access_block
      operator: is_null
    - path: configuration.public_access_block.BlockPublicAcls
      operator: not_equals
      value: true
    - path: configuration.public_access_block.BlockPublicPolicy
      operator: not_equals
      value: true

# Aerospace framing: why this matters in a mission-critical context
mission_context: >
  Telemetry and mission data stored in S3 must never be reachable from the
  public internet. A single misconfigured bucket can leak flight data or
  ground-system credentials.

# Guidance shown with the finding
remediation: >
  Enable all four Block Public Access settings on the bucket.

# Whether CloudSentinel may auto-fix this (Week 10)
auto_remediable: true
```

## Field reference

| Field | Required | Purpose |
|---|---|---|
| `id` | yes | Stable identifier like `S3.1`. Findings reference this. |
| `title` | yes | One-line human summary. |
| `description` | yes | What the misconfiguration is and why it's risky. |
| `severity` | yes | `critical`, `high`, `medium`, `low`. The baseline before risk scoring adjusts it. |
| `resource_type` | yes | Which resource type this applies to, or a list of types that share the check. |
| `compliance` | no | Mappings to frameworks (CIS, NIST). Drives compliance reporting. |
| `match` | yes | Selects which resources the policy evaluates. |
| `condition` | yes | The logic that determines a failure. |
| `mission_context` | no | The aerospace framing. Optional but encouraged. |
| `remediation` | yes | How to fix it, shown with every finding. |
| `auto_remediable` | yes | Whether the auto-remediation engine may act on it. |

## The condition language

Conditions are the heart of the schema. They need to be expressive enough to catch real misconfigurations but simple enough to write without programming. The design:

A `condition` is either a single check or a boolean combination (`any_of`, `all_of`, `none_of`) of checks. Each check has three parts:

- `path`: a dotted path into the resource (e.g. `configuration.publicly_accessible`)
- `operator`: how to compare (`equals`, `not_equals`, `is_null`, `is_true`, `contains`, `greater_than`, etc.)
- `value`: what to compare against (omitted for operators like `is_null`)

For checks that need to look inside arrays (like security group rules), we add an `exists` form: "does any element of this array match these sub-conditions?" That handles cases like "any ingress rule open to the world on port 22."

```yaml
# Example: SSH open to the internet
condition:
  exists:
    path: configuration.ingress_rules
    where:
      all_of:
        - path: open_to_world
          operator: is_true
        - path: from_port
          operator: less_than_or_equal
          value: 22
        - path: to_port
          operator: greater_than_or_equal
          value: 22
```

## Why this design holds up

It's declarative, so policies are data, not code. They can be version-controlled, reviewed in pull requests, and shared between teams without anyone running untrusted Python.

It's resource-type agnostic in structure: the same condition language works for S3, IAM, EC2, anything, because it operates on the normalized `configuration` object the data model guarantees.

It compiles to Rego, so the heavy lifting of evaluation is done by OPA, a mature, well-tested engine, not by hand-rolled logic that could have bugs.

## Design decision (resolved): minimal DSL plus a Rego escape hatch

The condition language stays deliberately minimal: the operators above plus the `exists`/`where` form for arrays. This covers roughly 90% of real policies. For the rare policy too complex to express cleanly in YAML, an author can supply raw Rego directly, which the engine runs as-is.

The principle behind this: **an abstraction has to earn its place by being simpler than what it hides.** The YAML layer exists only because it's easier to write than Rego. The moment a YAML policy becomes as complex as the equivalent Rego, the abstraction is no longer paying for itself, it's just indirection. So rather than contort the YAML into a full programming language to cover every edge case, we keep it simple for the common case and drop down to Rego for the uncommon one.
