# CloudSentinel

An open-source Cloud Security Posture Management (CSPM) tool for AWS. CloudSentinel scans a cloud environment, detects misconfigurations before they become breaches, scores each finding by contextual risk, and either auto-remediates or routes it for approval depending on severity.

It is a transparent, self-hosted alternative to commercial CSPM platforms like Wiz, Orca, and Prisma Cloud, built for teams that want full control and auditability over their security tooling rather than a black-box SaaS.

## Why this exists

Most cloud breaches do not come from sophisticated exploits. They come from misconfiguration: a public S3 bucket, an over-permissioned IAM role, a database exposed to the internet. Commercial CSPM tools catch these well but cost from tens of thousands to hundreds of thousands of dollars a year and run as closed SaaS, so you cannot inspect how they reach a verdict.

CloudSentinel fills the gap: a CSPM you can read, audit, self-host, and extend, with security rules written as version-controlled policy-as-code instead of hidden inside a vendor platform.

## What it does

- Scans S3, IAM, EC2, security groups, and RDS through read-only AWS APIs (agentless).
- Evaluates each resource against a policy library written in a simple YAML schema that compiles to Rego and runs on Open Policy Agent.
- Scores every finding 1 to 10 based on exposure, data sensitivity, and blast radius, rather than a flat pass or fail.
- Detects changes in real time via EventBridge, not just on a schedule.
- Auto-remediates safe findings and routes risky ones for human approval.
- Visualizes posture and attack paths in a React dashboard.
- Deploys into any AWS account with a single AWS CDK command.

## Architecture

CloudSentinel is a pipeline with one branch. An on-demand scan and a real-time change event both feed the same policy engine, so detection logic is written once and reused. See `docs/architecture.md` for the full description and `docs/architecture.drawio` for the editable diagram.

## Project status

Active development, built over a structured multi-week plan.

| Component | Status |
|---|---|
| Multi-resource scanner (S3, IAM, EC2, SG, RDS) | Built |
| Normalized data model | Built |
| Policy engine (YAML to Rego on OPA) | In progress |
| Risk scoring | Planned |
| Real-time detection (EventBridge + Lambda) | Planned |
| Auto-remediation | Planned |
| Attack-path graph | Planned |
| React dashboard | Planned |
| CDK deployment | Planned |

## Quick start

Requirements: Python 3.11+, AWS CLI v2 configured with read-only credentials (the `SecurityAudit` managed policy is sufficient).

```bash
git clone <your-repo-url>
cd cloudsentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Run a full account scan and write a snapshot:

```bash
python3 scripts/scan_account.py --profile <your-aws-profile> --output snapshot.json
```

The snapshot is a normalized inventory of your account's security-relevant configuration. It is the input every other component consumes.

Run the tests (these use mocked AWS, so no real account or credentials needed):

```bash
pytest tests/ -v
```

## Repository layout

```
scanner/        Resource collectors and the scan orchestrator
  collectors/   One module per AWS service
  models.py     The normalized Resource model
  scan.py       Runs all collectors into one snapshot
policies/       YAML policy library (in progress)
engine/         Policy evaluation engine (in progress)
api/            Backend API (planned)
dashboard/      React dashboard (planned)
infrastructure/ AWS CDK deployment (planned)
scripts/        CLI entry points
tests/          Test suite
docs/           Design documents and architecture
```

## Design documents

The thinking behind CloudSentinel lives in `docs/`:

- `architecture.md` — how the components fit together
- `data_model.md` — the normalized resource model and findings model
- `policy_schema.md` — the YAML policy format and why it compiles to Rego
- `threat_model.md` — the v1 policy set, each mapped to a CIS control

## License

MIT (to be added).
