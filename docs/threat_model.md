# CloudSentinel Threat Model

This document defines the misconfigurations CloudSentinel detects in its v1 release, and frames each one around the threat it poses to mission-critical cloud infrastructure. The framing is aerospace, but every control maps to a real CIS AWS Benchmark item, so the work is industry-credible, not themed for its own sake.

## The scenario

We model a fictional aerospace operator, **Orbital Systems**, running on AWS. Their environment has the kinds of assets a real launch and telemetry operation would have:

- **S3 buckets** holding telemetry archives, mission data, and ground-system configuration.
- **IAM roles and users** for engineers, mission control operators, and automated systems.
- **EC2 instances** running telemetry ingestion and ground-station software.
- **RDS databases** holding mission metadata and operational records.
- **Security groups** controlling network access to all of the above.

The threat actors we care about: an external attacker probing for internet-exposed assets, an insider with over-broad permissions, and a compromised credential being used for lateral movement. These are the same three a real SOC models.

## Why misconfiguration is the right thing to defend against

The research into Wiz, Orca, and Prisma Cloud all pointed at the same truth: most cloud breaches don't come from exotic exploits, they come from misconfiguration. A public bucket, an over-permissioned role, a database open to the internet. CloudSentinel's job is to catch these before they become incidents, which is why it evaluates configuration at deploy time, not just after the fact.

## The v1 policy set

Ten policies, each mapped to a CIS control and framed by its mission impact.

### S3.1 — Buckets must block all public access
**CIS 2.1.5. Severity: high. Auto-remediable.**
A bucket without full public-access-block can be exposed through ACLs or policy. In the Orbital scenario, a public telemetry bucket leaks flight data and potentially ground-system secrets. This is the single most common real-world cloud breach vector.

### S3.2 — Buckets must encrypt data at rest
**CIS 2.1.1. Severity: medium. Auto-remediable.**
Unencrypted mission data fails compliance and exposes data if storage media is ever compromised. Encryption at rest is table stakes for defense-adjacent workloads.

### IAM.1 — No IAM policies with full wildcard (`*:*`) permissions
**CIS 1.16. Severity: critical. Not auto-remediable (needs human review).**
A role or user with `Action: *` on `Resource: *` is effectively admin. If that credential is phished, the attacker owns the account, including the ability to halt or tamper with a launch sequence. Auto-remediation is unsafe here because removing the permission could break a legitimate system; this requires a human.

### IAM.2 — IAM users must have MFA enabled
**CIS 1.10. Severity: high. Not auto-remediable.**
A password-only user is one phish away from compromise. For mission control access, single-factor auth is unacceptable. Can't auto-fix because enabling MFA requires the user to enroll a device.

### IAM.3 — Access keys must be rotated within 90 days
**CIS 1.14. Severity: medium. Not auto-remediable.**
Stale long-lived keys are a standing liability; the longer they live, the more places they leak to. Disabling a key automatically could break production, so this flags for review.

### IAM.4 — No unused credentials
**CIS 1.12 / 1.13. Severity: medium. Not auto-remediable.**
An engineer who left the program but whose credentials still work is a classic insider/orphaned-access risk. Flags an active key or console password that hasn't been used in 45 days, for offboarding review. A service account whose key is in use isn't flagged.

### SG.1 — No unrestricted SSH (port 22) from the internet
**CIS 5.2. Severity: critical. Auto-remediable.**
SSH open to `0.0.0.0/0` is an open door to brute force and exploitation. On a ground-station host, that's direct access to mission infrastructure. Safe to auto-remediate by removing the offending rule.

### SG.2 — No unrestricted RDP (port 3389) from the internet
**CIS 5.2. Severity: critical. Auto-remediable.**
Same as SSH for Windows hosts. RDP exposed to the internet is among the most exploited misconfigurations in existence.

### SG.3 — No unrestricted access to database ports
**CIS 5.2. Severity: high. Auto-remediable.**
Database ports (3306, 5432, 1433) open to the world expose mission data stores directly. Should never be internet-reachable.

### EC2.1 — Instances must enforce IMDSv2
**CIS 5.6. Severity: high. Not auto-remediable.**
IMDSv1 is vulnerable to SSRF-based credential theft; this is exactly how the 2019 Capital One breach happened. An exposed telemetry server on IMDSv1 could leak its role credentials to an attacker. Changing metadata options can disrupt running software, so flag rather than auto-fix.

### RDS.1 — Databases must not be publicly accessible
**CIS (RDS section). Severity: critical. Not auto-remediable.**
A publicly accessible mission database is a direct path to the most sensitive data in the environment. Toggling this on a live database can sever application connectivity, so it requires human coordination.

## How severity and auto-remediation were decided

Two principles run through the table above:

**Severity reflects blast radius, not just likelihood.** A wildcard IAM policy is `critical` because if exploited it means total account compromise. An unrotated access key is `medium` because it's a liability but not an immediate breach.

**Auto-remediation is allowed only where the fix is safe and reversible.** Closing an SSH rule to the world is safe: legitimate access should come through a bastion or VPN anyway. Removing an IAM permission or flipping RDS public access could break a running system, so those flag for human approval instead. This maps directly to the approval-workflow design in Week 10.

## What v1 deliberately leaves out

To keep v1 focused, we're not yet covering: KMS key policies, CloudTrail configuration, VPC flow logs, Lambda permissions, or cross-account trust analysis. These are natural Week 12+ extensions once the core engine is proven. Naming them here shows the roadmap is deliberate, not an oversight.
