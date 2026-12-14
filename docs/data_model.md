# CloudSentinel Data Model

This document defines the normalized shape every scanned resource takes. It is the contract between the scanner (which produces resources) and everything downstream (the policy engine, risk scorer, graph builder, and dashboard, all of which consume them). The whole point of the model is that nothing downstream should ever need to know which AWS service a resource came from.

## The Resource object

Every resource, whether it's an S3 bucket, an IAM role, or an RDS database, is represented as a single `Resource` with this shape:

| Field | Type | Purpose |
|---|---|---|
| `resource_id` | string | The unique identifier. ARN where one exists, otherwise the natural ID (bucket name, security group ID). This is the primary key. |
| `resource_type` | string | Dotted lowercase type like `aws.s3.bucket`. Policies target resources by this field. |
| `account_id` | string | The AWS account the resource lives in. Matters once we go multi-account. |
| `region` | string | The region, or `global` for IAM. |
| `name` | string | Human-readable name for display. Not guaranteed unique. |
| `tags` | object | Flattened key-value tags. Used for both filtering and risk context (e.g. an `Environment=production` tag raises risk). |
| `configuration` | object | The security-relevant settings, normalized per resource type. This is what policies actually evaluate. |
| `relationships` | array | IDs of other resources this one references. Powers the attack-path graph in Week 12. |
| `collected_at` | timestamp | When the scan captured this. |

## Why these fields and not others

**Why keep the raw `configuration` instead of fully flattening everything?** Because we can't predict every attribute a future policy will want. The configuration object holds the security-relevant fields we've normalized, but for resource types we expand later, having a consistent place for service-specific config means we don't have to redesign the model each time. We normalize the high-value fields (like `open_to_world` for security group rules) and leave the rest accessible.

**Why a `relationships` array on every resource?** Because the single most important lesson from the Wiz/Orca research is that misconfigurations are dangerous in combination, not isolation. A public security group is only critical if an internet-facing EC2 instance uses it. The relationships array is what lets the graph engine connect a finding on one resource to its blast radius across others. We populate it now, even before the graph exists, so the data is ready when we build it.

**Why `account_id` when this is a single-account project?** Forward-compatibility. The multi-account stretch goal (if we get there in the extra weeks) needs every resource tagged with its origin account. Adding the field now costs nothing; retrofitting it later would mean re-scanning.

## The configuration object per resource type

Each collector populates `configuration` with a known set of fields. This is the part policy authors rely on, so it needs to be documented and stable.

### aws.s3.bucket
`creation_date`, `public_access_block` (the four block settings), `encryption`, `versioning`, `logging`, `policy`, `acl`

### aws.iam.role
`path`, `create_date`, `trust_policy` (decoded), `attached_policies`, `inline_policies`, `instance_profile_arns`, `max_session_duration`

### aws.iam.user
`create_date`, `password_last_used`, `mfa_enabled`, `access_key_count`, `access_keys` (with `age_days`, `idle_days` and status), `password_idle_days`, `attached_policies`, `inline_policies`, `group_policies`

In every policy document, `Statement` is always a list, even when AWS returned a single object. A managed policy that couldn't be read has `document` set to null.

### aws.ec2.security_group
`description`, `vpc_id`, `ingress_rules`, `egress_rules` (each rule normalized with an `open_to_world` flag)

### aws.ec2.instance
`instance_type`, `state`, `public_ip`, `public_addresses`, `has_public_ip` (any public IPv4 or IPv6 address), `security_group_ids`, `iam_instance_profile`, `imdsv2_required`

### aws.rds.instance
`engine`, `publicly_accessible`, `storage_encrypted`, `backup_retention_days`, `multi_az`, `deletion_protection`, `security_group_ids`

### Settings that couldn't be read
A setting that isn't configured is null. A setting that couldn't be read, for example because access was denied, is **missing** from `configuration` and listed in the snapshot's `errors`. No policy fires on a missing setting, so always show `errors` next to the findings.

## The snapshot

A full scan produces a snapshot: account metadata plus the flat list of all resources, plus per-collector counts and any collector errors. This is the unit of data that gets stored, evaluated, and displayed. One scan equals one snapshot.

## Design decisions (resolved)

**Snapshot storage: one file per scan.** At our scale (tens to hundreds of resources) a single JSON snapshot is simpler for every downstream reader and has no real downside. Splitting per resource type would only pay off at thousands of resources.

**Findings reference resources, they don't embed them.** A finding stores the `resource_id` it concerns plus the `snapshot_id` it was generated against. It does not copy the resource's data. This keeps findings small and guarantees a single source of truth for resource state: a finding can never disagree with the resource, because it doesn't carry its own copy.

The consequence we accept: a finding is only fully interpretable alongside the snapshot that produced it. If a resource is deleted and a later snapshot no longer contains it, an old finding's reference would dangle. We handle this with a hard rule: **every finding is tied to its originating snapshot by `snapshot_id`.** The dashboard renders a finding by joining it back to that snapshot on `snapshot_id` + `resource_id`. As long as snapshots are retained, references resolve cleanly.

### Finding shape (preview, built in Week 7)

| Field | Purpose |
|---|---|
| `finding_id` | Unique ID for this finding instance. |
| `snapshot_id` | The scan this finding came from. Required for resolving the reference. |
| `resource_id` | The resource this finding concerns. |
| `policy_id` | Which policy fired. |
| `severity` | The policy's declared severity. |
| `risk_score` | Contextual 1-10 score (Week 8). |
| `detected_at` | Timestamp. |

## Planned: finding context enrichment (presentation layer)

Findings stay lean (references only). But when a finding is *displayed* (report or
dashboard), the presentation layer joins it back to its snapshot resource and
surfaces the facts a human needs to judge it, without the policy or the finding
having to carry that context.

Example: IAM.2 flags a user with no MFA. At display time, the presentation layer
inspects the resource and shows supporting facts: whether the user has ever used
a console password (`password_last_used`), whether it has access keys, etc. From
those, a user without a console password and only access keys reads as a likely
service account. The tool does not *decide* whether that's acceptable; it gives
the user the information to decide.

This generalizes: every finding gets enriched with the relevant resource facts at
display time. The policy's job is detection; the presentation layer's job is
context. This keeps detection logic simple and findings lean while still giving
users meaningful, actionable information. Built when the report/dashboard output
layer is built.
