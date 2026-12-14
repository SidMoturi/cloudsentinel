"""Compile a YAML policy file to a Rego file.

Usage:
    python3 scripts/compile_policy.py cloudsentinel/policies/s3_1_public_access.yaml

Writes the generated Rego next to where you point it, under cloudsentinel/engine/generated/.
This lets you inspect the Rego and run it through OPA manually to confirm the
compiler produces correct output before we wire OPA execution into the engine.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudsentinel.engine.compiler import compile_policy
from cloudsentinel.engine.models import Policy


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 scripts/compile_policy.py <policy.yaml>", file=sys.stderr)
        return 1

    policy_path = Path(sys.argv[1])
    with open(policy_path) as f:
        data = yaml.safe_load(f)

    policy = Policy(**data)
    rego = compile_policy(policy)

    out_dir = Path(__file__).resolve().parent.parent / "cloudsentinel" / "engine" / "generated"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{policy_path.stem}.rego"
    out_path.write_text(rego)

    print(f"Compiled {policy.id} -> {out_path}")
    print(f"\nRun it against your snapshot with:\n")
    package = f"cloudsentinel.p_{policy.id.lower().replace('.', '_').replace('-', '_')}"
    print(
        f"  opa eval --format pretty --data {out_path} "
        f"--input snapshot.json \"data.{package}.violations\""
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
