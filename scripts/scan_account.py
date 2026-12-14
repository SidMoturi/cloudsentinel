"""Full account scan: runs every collector and writes a complete snapshot.

This is the real scanner (scan_s3.py was just the smoke test). It collects S3,
IAM roles, IAM users, security groups, EC2 instances, and RDS instances, then
prints a summary and optionally writes the full JSON snapshot to a file.

Usage:
    python3 scripts/scan_account.py --profile cloudsentinel
    python3 scripts/scan_account.py --profile cloudsentinel --output snapshot.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.scan import scan_account


def main() -> int:
    parser = argparse.ArgumentParser(description="Full CloudSentinel account scan.")
    parser.add_argument("--profile", default=None, help="AWS profile name")
    parser.add_argument("--region", default="us-east-1", help="Default region")
    parser.add_argument("--output", default=None, help="Write full JSON snapshot here")
    args = parser.parse_args()

    print(f"Starting full account scan (profile={args.profile or 'default'})...")
    print("This scans all enabled regions, so it may take a minute.\n")

    factory = AwsClientFactory(profile_name=args.profile, region=args.region)

    try:
        result = scan_account(factory)
    except Exception as e:
        print(f"ERROR: scan failed: {e}", file=sys.stderr)
        return 1

    print(f"Account:    {result.account_id}")
    print(f"Scanned at: {result.scanned_at.isoformat()}")
    print(f"Total resources: {len(result.resources)}\n")

    print("Breakdown by collector:")
    for name, count in result.counts.items():
        print(f"  {name:20} {count}")

    if result.errors:
        print("\nCollectors that hit errors (scan continued anyway):")
        for name, error in result.errors.items():
            print(f"  {name:20} {error}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(result.to_dict(), f, indent=2, default=str)
        print(f"\nWrote full snapshot to {args.output}")
    else:
        print("\nTip: re-run with --output snapshot.json to save the full snapshot.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
