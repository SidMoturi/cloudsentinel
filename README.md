# CloudSentinel

An open-source Cloud Security Posture Management (CSPM) tool for AWS. CloudSentinel scans your cloud environment in real time, detects misconfigurations before they cause breaches, scores them by contextual risk, and either auto-remediates or blocks deployment depending on severity.

Built as a transparent, self-hosted alternative to commercial CSPM platforms (Wiz, Orca, Prisma Cloud) for teams that want full control and auditability over their security tooling.

## Status

Active development. Week 5 of a 12-week build. Not production-ready.

## Quick Start

Requirements: Python 3.11+, AWS CLI v2 configured with read-only credentials.

```bash
git clone <your-repo-url>
cd cloudsentinel
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Run your first scan:

```bash
python scripts/scan_s3.py
```

This lists every S3 bucket in your account and prints its name, region, and creation date. It is the smoke test that confirms your environment is wired up correctly.

## Architecture

See `docs/architecture.md` (coming Week 5 Day 3).

## Tech Stack

- Python 3.11 + Boto3 (scanner)
- Open Policy Agent + Rego (policy engine)
- AWS Lambda + EventBridge (real-time detection)
- DynamoDB (findings store)
- React + Tailwind (dashboard)
- AWS CDK (deployment)

## License

MIT (to be added).
