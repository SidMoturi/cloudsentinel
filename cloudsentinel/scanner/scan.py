"""Scan orchestrator.

Runs every collector and assembles a single normalized snapshot of the account.
This snapshot is the input the policy engine consumes in Week 7. Everything
downstream (policy evaluation, risk scoring, the dashboard) reads this one
structure, which is why keeping the Resource shape consistent matters so much.

The orchestrator is deliberately tolerant: if one collector fails (e.g., the
account lacks RDS permissions), we log the error and keep going rather than
aborting the whole scan. A partial snapshot is more useful than no snapshot, as
long as it says what's missing: everything that couldn't be read is in errors.
"""

from __future__ import annotations

from datetime import datetime, timezone

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.context_signals import compute_signals
from cloudsentinel.scanner.collectors import (
    ec2_collector,
    iam_collector,
    rds_collector,
    s3_collector,
    sg_collector,
)
from cloudsentinel.scanner.models import Resource
from cloudsentinel.scanner.reading import describe_error


# Maps a readable collector name to the function that runs it. Adding a new
# resource type later means adding one line here.
COLLECTORS = {
    "s3_buckets": s3_collector.collect_buckets,
    "iam_roles": iam_collector.collect_roles,
    "iam_users": iam_collector.collect_users,
    "security_groups": sg_collector.collect_security_groups,
    "ec2_instances": ec2_collector.collect_instances,
    "rds_instances": rds_collector.collect_instances,
}


class ScanResult:
    """Holds the full results of a scan plus metadata about what ran."""

    def __init__(self, account_id: str):
        self.account_id = account_id
        self.scanned_at = datetime.now(timezone.utc)
        # Stable, human-readable ID for this snapshot. Findings reference this,
        # so it needs to be unambiguous. Format: <account>-<UTC timestamp>.
        self.snapshot_id = f"{account_id}-{self.scanned_at.strftime('%Y%m%dT%H%M%SZ')}"
        self.resources: list[Resource] = []
        self.errors: dict[str, str] = {}
        self.counts: dict[str, int] = {}

    def to_dict(self) -> dict:
        return {
            "snapshot_id": self.snapshot_id,
            "account_id": self.account_id,
            "scanned_at": self.scanned_at.isoformat(),
            "resource_count": len(self.resources),
            "counts_by_collector": self.counts,
            "errors": self.errors,
            "resources": [r.model_dump(mode="json") for r in self.resources],
        }


def scan_account(factory: AwsClientFactory) -> ScanResult:
    """Run all collectors against the account and return a combined result."""
    result = ScanResult(account_id=factory.account_id())

    for name, collector_fn in COLLECTORS.items():
        try:
            collected = collector_fn(factory, result.errors)
            result.resources.extend(collected)
            result.counts[name] = len(collected)
        except Exception as e:
            # Record the failure but keep scanning the other resource types.
            result.errors[name] = describe_error(e)
            result.counts[name] = 0

    # Stamp context signals (exposure/sensitivity/blast radius) onto every
    # resource once, so the policy engine and risk scorer read one source.
    for resource in result.resources:
        resource.context = compute_signals(resource)

    return result
