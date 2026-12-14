# Week 6 Proof of Concept: raw OPA before the compiler

Goal: run a hand-written Rego policy against your real `snapshot.json` and watch
OPA flag the public bucket. This proves the mechanism end to end before we build
the YAML-to-Rego compiler on top of it.

## What you have

`cloudsentinel/engine/poc/s3_public_access.rego` is a hand-written policy. It defines a set
called `violations` containing one object per S3 bucket that isn't fully
public-access-blocked. This is exactly the shape the compiler will generate
automatically from YAML later, but writing it by hand first makes the compiler
understandable.

## Run it

Make sure you have a fresh snapshot (the scan from Week 5):

```bash
cd ~/Downloads/cloudsentinel
source .venv/bin/activate
python3 scripts/scan_account.py --profile cloudsentinel --output snapshot.json
```

Now evaluate the policy against it with OPA:

```bash
opa eval --format pretty \
  --data cloudsentinel/engine/poc/s3_public_access.rego \
  --input snapshot.json \
  "data.cloudsentinel.s3_public_access.violations"
```

Breaking down that command:
- `--data` loads the policy file.
- `--input` loads your snapshot as the `input` document the policy reads.
- the final string is the query: "give me the value of the violations set."

## Expected output

A set with one entry: your `cloudsentinel-test-public-sm` bucket, flagged as
policy S3.1 at high severity. Something like:

```json
[
  {
    "policy_id": "S3.1",
    "resource_id": "arn:aws:s3:::cloudsentinel-test-public-sm",
    "severity": "high"
  }
]
```

The two buckets that block public access should NOT appear. If that's what you
see, the entire detection mechanism works: snapshot in, violations out.

## Why this matters

Everything else in Week 6 is automation of what you just did by hand. The
compiler turns YAML into files like `s3_public_access.rego`. The engine runs
`opa eval` for you and parses the result into findings. But the core loop,
"feed a snapshot and a Rego policy to OPA, get violations back," is exactly
what you just confirmed works.
