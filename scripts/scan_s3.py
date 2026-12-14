"""Smoke test: list every S3 bucket in the account and print a summary.

Run this first to confirm:
  1. Your AWS credentials are configured correctly
  2. The scanner package imports work
  3. You have read access to S3

Usage:
    python3 scripts/scan_s3.py
    python3 scripts/scan_s3.py --profile my-profile
    python3 scripts/scan_s3.py --output buckets.json

If this works end-to-end, you're ready for Day 2 (full multi-resource scanner).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Make 'scanner' importable when running this script directly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.collectors.s3_collector import collect_buckets


def main() -> int:
    parser = argparse.ArgumentParser(description="List S3 buckets in your AWS account.")
    parser.add_argument("--profile", default=None, help="AWS profile name (optional)")
    parser.add_argument("--region", default="us-east-1", help="Default region for clients")
    parser.add_argument("--output", default=None, help="Write full JSON output to this file")
    args = parser.parse_args()

    print(f"Scanning S3 buckets (profile={args.profile or 'default'})...")
    factory = AwsClientFactory(profile_name=args.profile, region=args.region)

    try:
        account_id = factory.account_id()
    except Exception as e:
        print(f"ERROR: Could not authenticate to AWS: {e}", file=sys.stderr)
        print("Check your AWS credentials with: aws sts get-caller-identity", file=sys.stderr)
        return 1

    print(f"Account: {account_id}\n")

    errors: dict[str, str] = {}
    resources = collect_buckets(factory, errors)
    for what, why in errors.items():
        print(f"  couldn't read {what}: {why}", file=sys.stderr)
    print(f"Found {len(resources)} bucket(s):\n")

    for r in resources:
        pab = r.configuration.get("public_access_block")
        # pab is a dict like {"BlockPublicAcls": True, "BlockPublicPolicy": True, ...}
        # A bucket with public access turned OFF returns all four fields as False.
        # A non-empty dict is still truthy even if all values are False, so we
        # check the actual field values explicitly.
        fully_blocked = (
            pab is not None
            and pab.get("BlockPublicAcls") is True
            and pab.get("BlockPublicPolicy") is True
            and pab.get("IgnorePublicAcls") is True
            and pab.get("RestrictPublicBuckets") is True
        )
        public = "PUBLIC ACCESS BLOCKED" if fully_blocked else "NO PUBLIC ACCESS BLOCK"
        encrypted = "ENCRYPTED" if r.configuration.get("encryption") else "NOT ENCRYPTED"
        print(f"  {r.name}")
        print(f"    region:  {r.region}")
        print(f"    created: {r.configuration['creation_date']}")
        print(f"    status:  {public} | {encrypted}")
        print()

    if args.output:
        with open(args.output, "w") as f:
            json.dump([r.model_dump(mode="json") for r in resources], f, indent=2, default=str)
        print(f"Wrote full output to {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
