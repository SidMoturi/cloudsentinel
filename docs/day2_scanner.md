# Day 2: Full Multi-Resource Scanner

Day 1 proved the pattern with S3. Day 2 builds out the four remaining collectors and a single orchestrator that produces a complete account snapshot. That snapshot is what the policy engine will consume in Week 7.

## What got built

Four new collectors, all following the same pattern as `s3_collector.py`:

- `cloudsentinel/scanner/collectors/iam_collector.py` — IAM roles and users, including attached/inline policies, trust policies, MFA status, and access key age. IAM is the highest-value target because identity misconfigurations cause most cloud breaches.
- `cloudsentinel/scanner/collectors/sg_collector.py` — security groups across all regions, with ingress/egress rules normalized and an `open_to_world` flag for rules exposed to 0.0.0.0/0.
- `cloudsentinel/scanner/collectors/ec2_collector.py` — EC2 instances with public IP status, attached security groups, IMDSv2 enforcement, and IAM instance profiles.
- `cloudsentinel/scanner/collectors/rds_collector.py` — RDS databases with public accessibility, encryption-at-rest, and backup retention.

Plus the orchestrator:

- `cloudsentinel/scanner/scan.py` — runs all six collectors, assembles one snapshot, and keeps going if any single collector fails.
- `scripts/scan_account.py` — the CLI that runs a full scan.

## Run it

Replace your local folder contents with the new zip (or just add the new files), then:

```bash
cd ~/Downloads/cloudsentinel
source .venv/bin/activate
python3 scripts/scan_account.py --profile cloudsentinel --output snapshot.json
```

Expected: a summary showing counts per collector, then a full snapshot written to `snapshot.json`. You'll see your 3 S3 buckets, your `cloudsentinel-dev` IAM user, a handful of default IAM roles AWS creates, and the default security groups in each region. EC2 and RDS will likely be 0 unless you spun some up.

Open `snapshot.json` and read through it. That single file is the entire input to everything we build next.

## Tests

```bash
pytest tests/ -v
```

You should see 6 passing. The new `test_collectors.py` uses `moto` to mock AWS, so it runs without touching your real account. This matters: it means we can develop and test collectors without AWS charges or credentials.

## Commit

```bash
git add .
git commit -m "Week 5 Day 2: full multi-resource scanner (IAM, EC2, SG, RDS) + orchestrator"
git push
```

## Read before Day 3

The three design decisions worth understanding:

1. **Why does the orchestrator catch exceptions per-collector instead of letting them bubble up?** Because in a real account, you might not have permission for every service, or a service might not be enabled in a region. A partial snapshot beats a crash. Look at the try/except in `scan.py`.

2. **Why do security groups and EC2 iterate every region but IAM and S3 don't?** IAM is global. S3 buckets have a region but the bucket list is global. EC2, security groups, and RDS are genuinely regional, so we have to ask each region separately.

3. **Why normalize security group rules into an `open_to_world` boolean instead of leaving the raw AWS format?** Because a policy author shouldn't have to know that AWS nests CIDR ranges inside `IpRanges[].CidrIp`. The collector does that translation once, so every policy downstream just checks `rule["open_to_world"]`.

Day 3 is architecture design: the data model doc, the policy schema spec, and the threat model. That's the part where the design decisions are yours, and I'll draft while you push back.
