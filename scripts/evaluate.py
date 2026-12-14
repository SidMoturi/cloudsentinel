"""Evaluate policies against a snapshot and print findings.

Two modes:
  --snapshot snapshot.json   evaluate an existing snapshot file
  --scan --profile NAME      scan the account first, then evaluate

Usage:
    python3 scripts/evaluate.py --snapshot snapshot.json
    python3 scripts/evaluate.py --scan --profile cloudsentinel
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudsentinel.engine.models import Severity
from cloudsentinel.engine.runner import OpaError, evaluate

SEVERITY_ORDER = [Severity.critical, Severity.high, Severity.medium, Severity.low]


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate CloudSentinel policies.")
    parser.add_argument("--snapshot", default="snapshot.json", help="Snapshot file to evaluate")
    parser.add_argument("--scan", action="store_true", help="Scan the account first")
    parser.add_argument("--profile", default=None, help="AWS profile (with --scan)")
    parser.add_argument("--policy-dir", default="cloudsentinel/policies", help="Directory of YAML policies")
    args = parser.parse_args()

    snapshot_path = Path(args.snapshot)

    if args.scan:
        from cloudsentinel.scanner.aws_client import AwsClientFactory
        from cloudsentinel.scanner.scan import scan_account

        print(f"Scanning account (profile={args.profile or 'default'})...")
        factory = AwsClientFactory(profile_name=args.profile)
        scan_result = scan_account(factory)
        snapshot_path.write_text(json.dumps(scan_result.to_dict(), indent=2, default=str))
        print(f"Wrote snapshot {scan_result.snapshot_id} ({len(scan_result.resources)} resources)\n")

    if not snapshot_path.exists():
        print(f"ERROR: snapshot not found: {snapshot_path}", file=sys.stderr)
        print("Run with --scan to create one, or point --snapshot at an existing file.", file=sys.stderr)
        return 1

    try:
        result = evaluate(snapshot_path, Path(args.policy_dir))
    except OpaError as e:
        print(f"ERROR running OPA: {e}", file=sys.stderr)
        return 1

    # Report skipped policies (if any) so a broken policy is visible, not silent.
    if result.skipped:
        print("Skipped policies (failed to load/compile):")
        for s in result.skipped:
            print(f"  {s}")
        print()

    print(f"Evaluated {len(result.loaded_policies)} policy(ies).")
    print(f"Findings: {len(result.findings)}\n")

    if not result.findings:
        print("No violations found.")
        return 0

    # Sort findings by risk score, highest first. This is the point of scoring:
    # the most important findings rise to the top regardless of policy severity.
    ranked = sorted(result.findings, key=lambda f: f.risk_score or 0, reverse=True)

    print("Findings by risk score (highest first):\n")
    for f in ranked:
        breakdown = " + ".join(f.risk_breakdown)
        print(f"  [{f.risk_score:>2}/10] {f.severity.value:8} [{f.policy_id}] {f.resource_id}")
        print(f"         {breakdown}")
    print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
