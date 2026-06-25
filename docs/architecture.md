# CloudSentinel Architecture

This document describes how CloudSentinel's components fit together. The editable diagram lives in `architecture.drawio` (open it at app.diagrams.net or in the draw.io desktop app).

## Data flow

CloudSentinel has two entry points that converge on the same policy engine.

**On-demand scan (the left spine, built):** The scanner connects to AWS with a read-only role and pulls resource configurations through Boto3, normalizing every resource into a consistent shape. That produces a snapshot. The policy engine evaluates the snapshot, the risk scorer enriches each finding with a contextual score, findings are stored, and the dashboard displays them.

**Real-time detection (the right path, later weeks):** EventBridge catches a resource change the moment it happens and fires a Lambda that runs the same policy engine against just the changed resource. This is what shifts CloudSentinel from "scan on a schedule" to "catch it as it happens," which is what commercial tools do.

The important design choice: both paths reuse one policy engine. A policy is written once and runs identically whether triggered by a full scan or a single change event. We don't maintain two copies of the detection logic.

## Components

**Scanner** (built): Boto3 collectors, one per resource type, all producing the normalized `Resource` shape. See `data_model.md`.

**Policy engine** (designed, Week 7): evaluates resources against the YAML policy library, compiling each policy to Rego and running it through OPA. See `policy_schema.md`.

**Risk scorer** (Week 8): turns pass/fail into a contextual 1-10 score based on exposure, data sensitivity, and blast radius.

**Graph engine** (Week 12): builds a relationship graph between resources using NetworkX, so a finding can be traced along an attack path (e.g. public security group, attached to an internet-facing instance, with an over-permissioned role).

**Findings store** (Week 9): DynamoDB. Findings reference resources by `resource_id` + `snapshot_id` rather than embedding them. See `data_model.md`.

**Remediation** (Week 10): Step Functions orchestrate auto-fixes for safe findings and approval workflows for risky ones. The auto-remediable flag in each policy controls which path a finding takes.

**Dashboard** (Week 13): React app showing the posture score, findings by severity, and attack-path visualizations.

**Deployment** (Week 14): the entire stack is defined in AWS CDK so it deploys with one command.

## Why this shape

The architecture is deliberately a pipeline with one branch. Each stage has a single responsibility and hands a well-defined artifact to the next: the scanner produces snapshots, the engine produces findings, the scorer enriches them, the store persists them, the dashboard renders them. That separation is what lets us build and test each piece independently, and it's why adding the real-time path later is cheap: it plugs into the existing engine instead of duplicating it.
