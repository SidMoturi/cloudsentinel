# Day 1 Setup Guide

Goal by end of day: you have the repo cloned, dependencies installed, AWS credentials wired up, and `python scripts/scan_s3.py` prints your buckets.

Total time: 1-2 hours, most of which is AWS account setup.

## 1. Local environment (15 min)

```bash
# Verify prereqs
python --version    # need 3.11+
aws --version       # need v2
git --version
```

If any are missing, install them first.

## 2. Get the code (5 min)

I'm delivering this as a zip. Extract it, then:

```bash
cd cloudsentinel
git init
git add .
git commit -m "Week 5 Day 1: repo skeleton + S3 collector"
```

Create an empty private repo on GitHub called `cloudsentinel`, then:

```bash
git remote add origin git@github.com:<your-username>/cloudsentinel.git
git push -u origin main
```

Keep it private until Week 16. No need to publish a half-built tool.

## 3. Python environment (5 min)

```bash
python -m venv .venv
source .venv/bin/activate         # macOS/Linux
# or: .venv\Scripts\activate      # Windows
pip install -e ".[dev]"
```

Verify the smoke tests pass:

```bash
pytest tests/ -v
```

You should see 3 passing tests. If yes, the package is wired up correctly.

## 4. AWS credentials (20 min)

You said you have a free tier account. Now we set up a dedicated IAM user for this project so we don't use root credentials.

In the AWS console:

1. Go to IAM → Users → Create user
2. Name: `cloudsentinel-dev`
3. Do NOT give it console access
4. Attach policies directly: `SecurityAudit` and `ReadOnlyAccess`
5. Create the user, then go to Security credentials → Create access key → CLI
6. Save the access key ID and secret somewhere safe (1Password, etc.)

Then locally:

```bash
aws configure --profile cloudsentinel
# Paste your access key ID
# Paste your secret
# Default region: us-east-1
# Default output: json
```

Verify it works:

```bash
aws sts get-caller-identity --profile cloudsentinel
```

You should see your account ID and the user ARN.

## 5. Create some test resources (15 min)

The scanner has nothing to find in an empty account. Create a few test resources you'll scan later:

In the S3 console, create three buckets:
- `cloudsentinel-test-private-<your-initials>` (leave default settings, fully private)
- `cloudsentinel-test-encrypted-<your-initials>` (enable default encryption with SSE-S3)
- `cloudsentinel-test-public-<your-initials>` (turn OFF "Block all public access" — yes, deliberately bad. We need a finding to detect. **Do not put real data in this bucket.**)

These are your test fixtures for the entire project. Tag each one with `Project=cloudsentinel-test`.

## 6. Set a budget alert (5 min)

In Billing → Budgets, create a budget:
- Type: Cost budget
- Amount: $20/month
- Alert at 50%, 80%, 100%
- Send to your email

This protects you if something runs away.

## 7. Run the smoke test (1 min)

```bash
python scripts/scan_s3.py --profile cloudsentinel
```

Expected output:

```
Scanning S3 buckets (profile=cloudsentinel)...
Account: 123456789012

Found 3 bucket(s):

  cloudsentinel-test-private-sm
    region:  us-east-1
    created: 2026-06-25T...
    status:  PUBLIC ACCESS BLOCKED | NOT ENCRYPTED

  cloudsentinel-test-encrypted-sm
    region:  us-east-1
    created: 2026-06-25T...
    status:  PUBLIC ACCESS BLOCKED | ENCRYPTED

  cloudsentinel-test-public-sm
    region:  us-east-1
    created: 2026-06-25T...
    status:  NO PUBLIC ACCESS BLOCK | NOT ENCRYPTED
```

That last bucket is the kind of finding CloudSentinel will eventually flag as a high-severity misconfiguration.

Also try writing full output to a file:

```bash
python scripts/scan_s3.py --profile cloudsentinel --output day1_output.json
```

Open the JSON and read through it. That's the shape of data every collector will produce.

## 8. Commit and push

```bash
git add .
git commit -m "Day 1 complete: smoke test passing against real AWS account"
git push
```

## What to read before Day 2

Open these three files and read every line:

1. `cloudsentinel/scanner/aws_client.py` — understand why we wrap boto3 sessions in a factory
2. `cloudsentinel/scanner/models.py` — understand the normalized Resource shape
3. `cloudsentinel/scanner/collectors/s3_collector.py` — understand the collector pattern

The key questions you should be able to answer:
- Why does the s3_collector make a separate regional client per bucket?
- Why does `_safe_call` only swallow specific error codes?
- What field of `Resource` would a policy use to check if a bucket is publicly accessible?

If anything is unclear, ask before Day 2.
