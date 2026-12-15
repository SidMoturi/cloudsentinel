"""The cloudsentinel command.

    cloudsentinel scan --profile NAME --output snapshot.json     read the account into a file
    cloudsentinel evaluate --snapshot snapshot.json              check a saved snapshot
    cloudsentinel evaluate --scan --profile NAME                 do both
    cloudsentinel reach versions|plan|run                         for agentscan: JSON in on stdin, out on stdout
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel import __version__
from cloudsentinel.engine.runner import (
    POLICY_DIR,
    EngineResult,
    NothingToCheckError,
    OpaError,
    evaluate,
)
from cloudsentinel.reach.audit_profile import AuditProfileRefused
from cloudsentinel.reach.contract import (
    MAXIMUM_REQUEST_CHARACTERS,
    BadRequest,
    NoCommonVersion,
    parse_request,
    stopped,
    versions_message,
)
from cloudsentinel.reach.guard import remove_aws_environment
from cloudsentinel.reach.run import AwsFiles, make_plan, run_plan
from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.scan import ScanResult, scan_account

MAXIMUM_LISTED = 20


def parse_arguments(arguments: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cloudsentinel", description="Checks an AWS account for risky settings. Read-only."
    )
    parser.add_argument("--version", action="version", version=f"cloudsentinel {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Read the account, and optionally save a snapshot")
    scan.add_argument("--profile", help="AWS profile name")
    scan.add_argument("--region", default="us-east-1", help="Default region")
    scan.add_argument("--output", type=Path, help="Write the full JSON snapshot here")

    check = commands.add_parser("evaluate", help="Check a snapshot against the policies")
    source = check.add_mutually_exclusive_group()
    source.add_argument("--snapshot", type=Path, default=Path("snapshot.json"), help="Snapshot file")
    source.add_argument("--scan", action="store_true", help="Scan the account now instead")
    check.add_argument("--profile", help="AWS profile name (with --scan)")
    check.add_argument("--region", default="us-east-1", help="Default region (with --scan)")
    check.add_argument("--policy-dir", type=Path, default=POLICY_DIR, help="Use your own policies")

    reach = commands.add_parser(
        "reach", help="For agentscan: what the AWS logins an agent can use are allowed to do"
    )
    reach.add_argument(
        "action",
        choices=["versions", "plan", "run"],
        help="versions and plan make no AWS call. run needs a plan_id and the account ID the person typed",
    )
    return parser.parse_args(arguments)


def print_not_checked(reasons: list[str]) -> None:
    if not reasons:
        return
    print(f"NOT A COMPLETE SCAN: {len(reasons)} thing(s) couldn't be checked")
    for reason in reasons[:MAXIMUM_LISTED]:
        print(f"  {reason}")
    if len(reasons) > MAXIMUM_LISTED:
        print(f"  and {len(reasons) - MAXIMUM_LISTED} more")
    print()


def run_scan(profile: str | None, region: str) -> ScanResult:
    print(f"Scanning every enabled region (profile={profile or 'default'}). This can take a minute.\n")
    result = scan_account(AwsClientFactory(profile_name=profile, region=region))
    print(f"Account {result.account_id}: {len(result.resources)} resources")
    for name, count in result.counts.items():
        print(f"  {name:20} {count}")
    print()
    return result


def write_snapshot(result: ScanResult, path: Path) -> None:
    path.write_text(json.dumps(result.to_dict(), indent=2, default=str))


def scan_command(options: argparse.Namespace) -> int:
    result = run_scan(options.profile, options.region)
    print_not_checked([f"{what}: {why}" for what, why in result.errors.items()])
    if options.output:
        write_snapshot(result, options.output)
        print(f"Wrote the snapshot to {options.output}. It describes your account, so don't commit it.")
    return 0


def evaluate_command(options: argparse.Namespace) -> int:
    if options.scan:
        result = run_scan(options.profile, options.region)
        with tempfile.TemporaryDirectory() as folder:
            snapshot_path = Path(folder) / "snapshot.json"
            write_snapshot(result, snapshot_path)
            print_findings(evaluate(snapshot_path, options.policy_dir))
        return 0
    if not options.snapshot.exists():
        print(f"ERROR: {options.snapshot} doesn't exist. Use --scan to check the account now.", file=sys.stderr)
        return 1
    print_findings(evaluate(options.snapshot, options.policy_dir))
    return 0


def print_findings(result: EngineResult) -> None:
    print_not_checked(
        [f"{what}: {why}" for what, why in result.scan_errors.items()]
        + [f"Policy {error}" for error in result.skipped]
    )
    print(f"Ran {len(result.loaded_policies)} policies. Findings: {len(result.findings)}\n")
    if not result.findings:
        print("No violations found." if result.is_complete else "No violations found in the part that was checked.")
        return
    print("Findings by risk score (highest first):\n")
    for finding in sorted(result.findings, key=lambda finding: finding.risk_score or 0, reverse=True):
        print(f"  [{finding.risk_score:>2}/10] {finding.severity.value:8} [{finding.policy_id}] {finding.resource_id}")
        print(f"         {' + '.join(finding.risk_breakdown)}")


def reach_command(action: str, files: AwsFiles | None = None) -> int:
    """JSON out on stdout, and nothing else there. Messages go to stderr."""
    if action == "versions":
        print(json.dumps(versions_message()))
        return 0
    remove_aws_environment()
    try:
        request = parse_request(sys.stdin.read(MAXIMUM_REQUEST_CHARACTERS + 1))
    except NoCommonVersion as problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        print(json.dumps(stopped("no_common_version")))
        return 0
    except BadRequest as problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        return 2
    try:
        plan_or_run = make_plan if action == "plan" else run_plan
        message = plan_or_run(request, files or AwsFiles.in_home())
    except AuditProfileRefused as problem:
        print(f"The audit profile '{request.profile}' was refused: {problem}.", file=sys.stderr)
        message = stopped("audit_profile_refused", limit=request.max_calls)
    except BadRequest as problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        return 2
    print(json.dumps(message))
    return 0


def main(arguments: list[str] | None = None) -> int:
    options = parse_arguments(arguments)
    if options.command == "reach":
        return reach_command(options.action)
    command = scan_command if options.command == "scan" else evaluate_command
    try:
        return command(options)
    except (BotoCoreError, ClientError) as error:
        print(f"ERROR: couldn't scan the account: {error}", file=sys.stderr)
    except (NothingToCheckError, OpaError, json.JSONDecodeError) as error:
        print(f"ERROR: couldn't check the policies: {error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
