# CloudSentinel

**An open-source Cloud Security Posture Management (CSPM) tool for AWS.** CloudSentinel scans an AWS account, detects misconfigurations before they become breaches, scores each finding by contextual risk, and connects related findings into **attack paths** — the toxic combinations that turn small mistakes into full account compromise.

It's a transparent, self-hostable alternative to commercial CSPM platforms like Wiz, Orca, and Prisma Cloud, built to be read, audited, and extended rather than treated as a black box.

![CloudSentinel dashboard showing security posture, severity breakdown, and a detected attack path](docs/images/dashboard-overview.png)

---

## What makes it notable

- **Attack-path detection.** Most scanners give you a flat list of individual problems. CloudSentinel builds a graph of resource relationships and finds the chains an attacker would actually walk — e.g. *internet → open security group → EC2 instance → admin role* — and surfaces them as their own critical category. The instance has to be running and have a public address. Instances that are only reachable through a load balancer aren't covered yet. This is the "toxic combination" model that separates a serious CSPM from a checklist.

- **Policy-as-code with a custom DSL.** Security rules are written in a simple YAML schema that **compiles to Rego and runs on Open Policy Agent** (the same engine Wiz and Prisma Cloud use). Analysts author rules without ever learning Rego; the engine gets OPA's battle-tested evaluation.

- **Contextual risk scoring.** Findings aren't flat labels. Each gets a 1–10 score derived from the policy's base severity plus the resource's real context (internet exposure, data sensitivity, blast radius), and every score ships with a transparent breakdown of how it was computed.

- **One-button experience.** A FastAPI backend and a React "mission-control" dashboard turn the whole pipeline into a single click: scan the account, evaluate every policy, score and rank the findings, detect attack paths, and render it all.

---

## How it looks

Findings are ranked by risk, and each one explains what's wrong, how to fix it, and exactly why it was scored the way it was.

![An expanded S3 and security-group finding showing description, remediation, and risk breakdown](docs/images/findings-detail.png)

![An expanded IAM admin finding and the ranked findings list](docs/images/findings-iam.png)

---

## How it works

CloudSentinel is a pipeline with one branch:

```
AWS account
    │  (read-only scan, Boto3)
    ▼
Scanner ──► normalized resource snapshot
    │
    ├──► Policy engine (YAML → Rego → OPA) ──► findings
    │           │
    │           ▼
    │      Risk scorer ──► scored, ranked findings
    │
    └──► Attack-path graph ──► toxic combinations
                    │
                    ▼
        FastAPI backend ──► React dashboard
```

- **Scanner** (`cloudsentinel/scanner/`) — collects S3, IAM, EC2, security groups, and RDS through read-only AWS APIs and normalizes every resource into one consistent shape.
- **Policy engine** (`cloudsentinel/engine/compiler.py`, `cloudsentinel/engine/runner.py`) — compiles YAML policies to Rego and evaluates them through OPA.
- **Risk scorer** (`cloudsentinel/engine/scorer.py`) — turns flat severities into contextual 1–10 scores with breakdowns.
- **Attack-path graph** (`cloudsentinel/engine/graph.py`) — builds a directed relationship graph with NetworkX and detects internet-to-admin attack chains.
- **API + dashboard** (`cloudsentinel/api/`, `dashboard/`) — a FastAPI backend and a React front end.

## Policy coverage

Thirteen policies across the highest-impact misconfiguration areas, each mapped to a CIS AWS Benchmark control:

| Area | Policies |
|---|---|
| S3 | public access, wildcard bucket policy, missing access logging |
| IAM | wildcard admin (roles and users, including through groups), missing MFA, old access keys, unused credentials |
| Security groups | open SSH, open RDP, open database ports, all-ports-open, permissive default group |
| RDS | public accessibility |

Adding a policy is writing one YAML file — no code changes. Policies can also opt into finding grouping (`group_findings: true`), so an issue that recurs across many interchangeable resources — like the default security group in every region — collapses into a single finding instead of flooding the list.

## Tech stack

Python · Boto3 · Open Policy Agent (Rego) · FastAPI · NetworkX · React · Vite

## Running it locally

Requirements: Python 3.11+, Node 18+, the OPA binary, and AWS credentials with the `SecurityAudit` managed policy.

```bash
# backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dashboard]"
uvicorn cloudsentinel.api.server:app --reload --port 8000

# frontend (second terminal)
cd dashboard && npm install && npm run dev
```

Open http://localhost:5173 and click **Run scan**. It uses the AWS profile named `cloudsentinel`. To use another one, set `CLOUDSENTINEL_PROFILE` before starting the backend.

You can also run it without the dashboard. This works from any folder:

```bash
cloudsentinel evaluate --scan --profile <your-aws-profile>
```

If something couldn't be read, such as a bucket that denies access, the results say **not a complete scan** and list what's missing. Having no findings is only an all-clear when that message isn't there.

To run the tests, use `pip install -e ".[dev]"` and then `pytest`. They use mocked AWS and never contact a real account. The policy tests need OPA, and are skipped without it.

## For agentscan: `cloudsentinel reach`

[agentscan](https://github.com/SidMoturi/agentscan) uses this command to ask what the AWS logins an AI agent can use are allowed to do. It's being built, and today it confirms the account and finds who owns each access key. The design is agentscan's `docs/CLOUD_REACH.md`.

```
cloudsentinel reach versions   # the interface versions it supports. No AWS call
cloudsentinel reach plan       # reads a request on stdin, lists the calls it would make. No AWS call
cloudsentinel reach run        # the same request, plus the plan_id and the account ID a person typed
```

- **Only the audit profile you name.** It's refused if it's `default`, assumes a role, runs a program to sign in, or is one of the logins being checked. Every `AWS_*` variable is cleared first.
- **Only the calls on its list,** all read-only. One hook on the session stops anything else before it's sent, including calls botocore would make by itself. Signing in by assuming a role, running `credential_process` or asking the machine's metadata service is taken out of botocore's chain.
- **The account first.** The first call confirms the account. If it isn't the one the person typed, it stops there.
- **JSON in, JSON out, nothing written to disk.** The format is in `tests/fixtures/cloud-reach`, shared with agentscan.

## Design notes

The reasoning behind the major design decisions lives in `docs/`:

- `policy_schema.md` — the YAML-to-Rego DSL and why it compiles rather than interprets
- `risk_scoring.md` — the scoring model and why the weights are what they are
- `threat_model.md` — the policy set and the threat each control addresses
- `architecture.md` / `data_model.md` — how the pieces fit and the normalized resource shape

## Status

Built as a solo project. The detection engine, risk scoring, dashboard, and attack-path graph are complete and working against live AWS accounts. Natural next steps: real-time detection via EventBridge, auto-remediation workflows, and expanded permission-graph analysis.

## License

MIT. See [LICENSE](LICENSE).
