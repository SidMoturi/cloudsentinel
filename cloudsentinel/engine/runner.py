"""Engine runner.

Ties the whole evaluation pipeline together:

  1. Load every YAML policy from a directory into Policy objects.
  2. Validate each compiles standalone; skip and report any that don't.
  3. Merge the valid ones into one shared-package Rego bundle.
  4. Invoke `opa eval` as a subprocess against the bundle + a snapshot.
  5. Parse OPA's JSON output (defensively) into raw violations.
  6. Turn each violation into a Finding, stamped with snapshot_id + timestamp.

This is what replaces running `opa eval` by hand. The output is a list of
Finding objects ready to be stored or displayed.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

import yaml

from cloudsentinel.engine.compiler import SHARED_PACKAGE, compile_bundle, compile_policy_standalone
from cloudsentinel.engine.models import Finding, Policy, Severity
from cloudsentinel.engine.scorer import score_finding


# The policies that come with CloudSentinel, wherever it's run from.
POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"


class PolicyLoadError(Exception):
    """Raised when a policy file can't be parsed or compiled. Carries which file."""

    def __init__(self, path: Path, original: Exception):
        self.path = path
        self.original = original
        super().__init__(f"{path.name}: {type(original).__name__}: {original}")


class OpaError(Exception):
    """Raised when OPA itself fails (non-zero exit, bad output, not installed)."""


class NothingToCheckError(Exception):
    """Raised when there are no policies to run, or no resources to run them on. Without it, the
    result would be "no violations", which reads as an all-clear."""


class EngineResult:
    """The outcome of an evaluation run."""

    def __init__(self):
        self.findings: list[Finding] = []
        self.loaded_policies: list[Policy] = []
        self.skipped: list[PolicyLoadError] = []
        self.scan_errors: dict[str, str] = {}  # what the scan couldn't read, from the snapshot

    @property
    def is_complete(self) -> bool:
        """Whether everything was checked. If not, having no findings proves nothing."""
        return not self.skipped and not self.scan_errors


def load_policies(policy_dir: Path) -> tuple[list[Policy], list[PolicyLoadError]]:
    """Load and validate all policies in a directory.

    Returns (valid_policies, skipped_with_errors). A policy that fails to parse
    or compile is skipped and reported rather than aborting the whole load, so
    one bad file doesn't take down the entire scan.
    """
    valid: list[Policy] = []
    skipped: list[PolicyLoadError] = []

    for path in sorted(policy_dir.glob("*.yaml")):
        try:
            policy = Policy(**yaml.safe_load(path.read_text()))
            # Validate it compiles in isolation before we trust it in the bundle.
            compile_policy_standalone(policy)
            valid.append(policy)
        except Exception as e:
            skipped.append(PolicyLoadError(path, e))

    return valid, skipped


def evaluate(
    snapshot_path: Path, policy_dir: Path = POLICY_DIR, opa_binary: str = "opa"
) -> EngineResult:
    """Run all policies against a snapshot and return findings.

    Raises NothingToCheckError if no policy loads or the file isn't a snapshot.
    """
    result = EngineResult()

    # 1-2. Load + validate policies.
    policies, skipped = load_policies(policy_dir)
    result.loaded_policies = policies
    result.skipped = skipped
    if not policies:
        reasons = "".join(f"\n  {error}" for error in skipped)
        raise NothingToCheckError(f"No policy could be loaded from {policy_dir}.{reasons}")

    # 3. Build the merged bundle.
    bundle_rego = compile_bundle(policies)

    # Read snapshot_id so findings can reference it, and build a lookup from
    # resource_id to its context signals so findings can be scored.
    snapshot = json.loads(snapshot_path.read_text())
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("resources"), list):
        raise NothingToCheckError(f"{snapshot_path} isn't a CloudSentinel snapshot.")
    result.scan_errors = snapshot.get("errors", {})
    snapshot_id = snapshot.get("snapshot_id", "unknown-snapshot")
    context_by_resource = {
        r["resource_id"]: r.get("context", {}) for r in snapshot["resources"]
    }

    # 4. Invoke OPA against a temp bundle file.
    raw_violations = _run_opa(opa_binary, bundle_rego, snapshot_path)

    # 6. Build findings, scoring each against its resource's context.
    for v in raw_violations:
        finding = Finding(
            snapshot_id=snapshot_id,
            resource_id=v["resource_id"],
            policy_id=v["policy_id"],
            severity=Severity(v["severity"]),
        )
        context = context_by_resource.get(finding.resource_id, {})
        finding.risk_score, finding.risk_breakdown = score_finding(finding, context)
        result.findings.append(finding)

    return result


def _run_opa(opa_binary: str, bundle_rego: str, snapshot_path: Path) -> list[dict]:
    """Invoke `opa eval` and return the raw violations list.

    We write the bundle to a temp file, run OPA with JSON output, and dig the
    violations out of OPA's nested result structure defensively.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".rego", delete=False) as f:
        f.write(bundle_rego)
        bundle_path = f.name

    try:
        query = f"data.{SHARED_PACKAGE}.violations"
        cmd = [
            opa_binary,
            "eval",
            "--format", "json",
            "--data", bundle_path,
            "--input", str(snapshot_path),
            query,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            raise OpaError(
                f"Could not find the '{opa_binary}' binary. Is OPA installed and on PATH?"
            )
        except subprocess.TimeoutExpired:
            raise OpaError("OPA evaluation timed out after 60 seconds.")

        if proc.returncode != 0:
            raise OpaError(f"OPA exited {proc.returncode}:\n{proc.stderr.strip()}")

        return _parse_opa_output(proc.stdout)
    finally:
        Path(bundle_path).unlink(missing_ok=True)


def _parse_opa_output(stdout: str) -> list[dict]:
    """Dig the violations array out of OPA's JSON output, checking each level.

    OPA's --format json wraps the result like:
      {"result": [{"expressions": [{"value": [ ...violations... ]}]}]}

    If a query matches nothing, "result" may be absent entirely, which means
    zero violations, not an error. We distinguish "no matches" (fine) from
    "unexpected shape" (loud failure).
    """
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise OpaError(f"OPA output was not valid JSON: {e}\nRaw output:\n{stdout[:500]}")

    result = data.get("result")
    if result is None:
        return []  # no matches at all

    try:
        # Defensive: verify each level is the type we expect before indexing.
        if not isinstance(result, list) or not result:
            return []
        expressions = result[0].get("expressions")
        if not isinstance(expressions, list) or not expressions:
            return []
        value = expressions[0].get("value")
        if value is None:
            return []
        if not isinstance(value, list):
            raise OpaError(f"Expected violations to be a list, got {type(value).__name__}")
        return value
    except (KeyError, IndexError, AttributeError) as e:
        raise OpaError(
            f"OPA output had an unexpected shape ({type(e).__name__}: {e}). "
            f"Raw output:\n{stdout[:500]}"
        )
