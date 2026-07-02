# CloudSentinel Risk Scoring

A finding's policy severity (critical/high/medium/low) says how bad the
*misconfiguration type* is in the abstract. It does not say how bad *this
instance* is. A public bucket that's an empty test artifact and a public bucket
tagged `production` holding data get the same severity but represent very
different real risk.

Risk scoring produces a contextual 1-10 score per finding by anchoring on the
policy severity and adjusting for the context of the specific resource. The score
is always accompanied by a breakdown, so it is never a black box: a user can see
exactly why a finding scored what it did, and disagree with it.

## The four inputs

1. **Base severity (the anchor).** Intrinsic to the misconfiguration type, from
   the policy. A wildcard-admin policy is inherently more dangerous than a
   missing access log, regardless of context. This sets the floor.

2. **Exposure (context).** Is the resource reachable from the internet? This is
   the single biggest risk multiplier: it's the difference between a
   misconfiguration an external attacker can reach and one they can't.

3. **Sensitivity (context).** Does the resource hold or touch valuable data?
   Inferred from signals we have, primarily tags (e.g. `Environment=production`,
   `DataClassification`). Honestly acknowledged as a weak signal: most resources
   are not tagged well, and we do not inspect data contents. Absence of a
   sensitivity signal is treated as "unknown", not "not sensitive".

4. **Blast radius (context).** How much damage from this resource alone? In v1
   this is "how privileged is this resource in isolation" (an admin role has a
   large blast radius, a read-only role a small one). The full version, tracing
   what a compromised resource can reach across the account, requires the
   relationship graph and arrives in a later phase.

## The formula (hybrid: additive + combination bonus)

    base by severity:  critical = 8, high = 6, medium = 4, low = 2
    + 2  if exposed
    + 1  if sensitive
    + 1  if high blast radius
    + 1  bonus if exposed AND sensitive   (the toxic-combination effect)
    capped at 10, floored at 1

The design is additive for transparency: any score can be explained as a sum of
named contributions. The single exception is the exposed-AND-sensitive bonus,
which encodes the most important interaction (a resource that is both reachable
and valuable is disproportionately dangerous, the core Wiz "toxic combination"
insight) without adopting a fully multiplicative model whose weights would be
harder to reason about.

Exposure is weighted highest (+2) among the context factors because for a tool
whose job is catching internet-reachable misconfigurations, reachability is the
dominant real-world risk driver.

## Why the weights are what they are

The weights are a defensible judgment, not a scientific truth. Every CSPM vendor
invents its own scoring and they all differ. The goal is not a "correct" formula
but a transparent, defensible one whose reasoning a user can follow and override.
The breakdown attached to every score is what makes that possible.

## Example

A public S3 bucket (S3.1, base high = 6), internet-exposed (+2), tagged
`Environment=production` so treated as sensitive (+1), plus the exposed-and-
sensitive bonus (+1) = 10/10. The breakdown reads:
"high base (6) + exposed (2) + sensitive (1) + exposed&sensitive bonus (1)".

A public S3 bucket with no sensitivity signal: 6 + 2 = 8/10, breakdown
"high base (6) + exposed (2)".
