"""Build the merged Rego bundle from all policies in cloudsentinel/policies/.

Validates each policy compiles standalone first (so a broken policy is caught in
isolation with a clear message), then merges the valid ones into one shared
package and writes it to cloudsentinel/engine/generated/bundle.rego.

Usage:
    python3 scripts/build_bundle.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudsentinel.engine.compiler import SHARED_PACKAGE, compile_bundle, compile_policy_standalone
from cloudsentinel.engine.models import Policy


def main() -> int:
    policy_dir = Path(__file__).resolve().parent.parent / "cloudsentinel" / "policies"
    policy_files = sorted(policy_dir.glob("*.yaml"))
    if not policy_files:
        print("No policy files found in cloudsentinel/policies/", file=sys.stderr)
        return 1

    valid: list[Policy] = []
    for pf in policy_files:
        try:
            policy = Policy(**yaml.safe_load(pf.read_text()))
            # Validate it compiles in isolation before trusting it in the bundle.
            compile_policy_standalone(policy)
            valid.append(policy)
            print(f"  ok   {policy.id:8} {pf.name}")
        except Exception as e:
            print(f"  FAIL {pf.name}: {type(e).__name__}: {e}", file=sys.stderr)

    if not valid:
        print("No valid policies to bundle.", file=sys.stderr)
        return 1

    bundle = compile_bundle(valid)
    out_dir = Path(__file__).resolve().parent.parent / "cloudsentinel" / "engine" / "generated"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "bundle.rego"
    out_path.write_text(bundle)

    print(f"\nBundled {len(valid)} policy(ies) -> {out_path}")
    print("\nRun against your snapshot with:\n")
    print(
        f"  opa eval --format pretty --data {out_path} "
        f'--input snapshot.json "data.{SHARED_PACKAGE}.violations"'
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
