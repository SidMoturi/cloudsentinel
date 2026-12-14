"""CloudSentinel local API server.

A small FastAPI backend that the dashboard calls. Two endpoints:

  POST /scan   run a fresh scan + evaluation, return the scored findings
  GET  /findings  return the most recent results (so the page can load without
                  forcing a scan every time)

It calls the existing scanner and engine directly. Findings are held in memory
for the life of the process, which is all a local one-button tool needs.

Run with:
    uvicorn cloudsentinel.api.server:app --reload --port 8000
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from cloudsentinel.engine.graph import build_graph, find_attack_paths
from cloudsentinel.engine.runner import evaluate
from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.scan import scan_account

app = FastAPI(title="CloudSentinel", version="0.1.0")

# The React dev server runs on a different port, so allow it to call this API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

AWS_PROFILE = os.environ.get("CLOUDSENTINEL_PROFILE", "cloudsentinel")

# In-memory store of the latest results. Fine for a local single-user tool.
_latest: dict = {
    "summary": None,
    "findings": [],
    "attack_paths": [],
    "not_checked": [],  # what couldn't be read or run, so an empty list of findings isn't misread
    "scanned_at": None,
    "account_id": None,
}


def _severity_counts(findings: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _posture(findings: list[dict]) -> dict:
    """A single 0-100 posture number plus a breakdown of how it was derived.

    Starts at 100 and subtracts each finding's risk score as a penalty, so a few
    high-risk findings hurt more than many low-risk ones. Floored at 0. The
    breakdown shows the penalty contributed by each severity tier, so the number
    is never a black box, consistent with how individual findings are scored.
    """
    if not findings:
        return {"score": 100, "breakdown": ["no findings"]}

    penalty_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        penalty_by_severity[f["severity"]] += f["risk_score"]

    total_penalty = sum(penalty_by_severity.values())
    score = max(0, 100 - total_penalty)

    breakdown = []
    for sev in ("critical", "high", "medium", "low"):
        pen = penalty_by_severity[sev]
        if pen > 0:
            breakdown.append(f"{sev}: -{pen}")

    return {"score": score, "breakdown": breakdown}


def _group_findings(findings: list[dict], policy_by_id: dict) -> list[dict]:
    """Collapse findings for policies with group_findings=true into one entry.

    Non-grouped policies pass through unchanged (each resource stays its own
    finding). Grouped policies become a single finding carrying the resource
    count and the list of affected resource ids, and count once toward scoring.
    """
    grouped: dict[str, dict] = {}
    result: list[dict] = []

    for f in findings:
        policy = policy_by_id.get(f["policy_id"])
        if policy and policy.group_findings:
            if f["policy_id"] not in grouped:
                # First occurrence becomes the representative entry.
                entry = dict(f)
                entry["grouped"] = True
                entry["resource_count"] = 1
                entry["grouped_resource_ids"] = [f["resource_id"]]
                grouped[f["policy_id"]] = entry
                result.append(entry)
            else:
                entry = grouped[f["policy_id"]]
                entry["resource_count"] += 1
                entry["grouped_resource_ids"].append(f["resource_id"])
        else:
            f["grouped"] = False
            result.append(f)

    return result


def _run_scan_and_evaluate() -> dict:
    factory = AwsClientFactory(profile_name=AWS_PROFILE)
    scan_result = scan_account(factory)

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(scan_result.to_dict(), f, default=str)
        snapshot_path = Path(f.name)

    try:
        engine_result = evaluate(snapshot_path)
    finally:
        snapshot_path.unlink(missing_ok=True)

    # Build a lookup of policy metadata by id. Findings stay lean (references
    # only); the API joins in the policy's description/remediation/context here,
    # at display time, which is exactly the split the data model calls for.
    policy_by_id = {p.id: p for p in engine_result.loaded_policies}

    findings = []
    for fnd in engine_result.findings:
        policy = policy_by_id.get(fnd.policy_id)
        findings.append(
            {
                "finding_id": fnd.finding_id,
                "policy_id": fnd.policy_id,
                "resource_id": fnd.resource_id,
                "severity": fnd.severity.value,
                "risk_score": fnd.risk_score,
                "risk_breakdown": fnd.risk_breakdown,
                # Policy metadata for the detail panel:
                "title": policy.title if policy else fnd.policy_id,
                "description": policy.description.strip() if policy else "",
                "remediation": policy.remediation.strip() if policy else "",
                "mission_context": (
                    policy.mission_context.strip() if policy and policy.mission_context else ""
                ),
            }
        )

    # Collapse findings for policies that opted into grouping (group_findings:
    # true). These are the same issue repeated across interchangeable resources
    # (e.g. the default security group in every region), so we show one entry
    # with a resource count instead of flooding the list. Each group penalizes
    # the posture score once, not once per resource.
    findings = _group_findings(findings, policy_by_id)
    findings.sort(key=lambda f: f["risk_score"], reverse=True)

    # Build the attack-path graph from the same snapshot and detect toxic
    # combinations. These are surfaced as their own category, separate from the
    # individual findings, which are left unchanged.
    attack_paths = find_attack_paths(build_graph(scan_result.to_dict()["resources"]))

    _latest.update(
        {
            "summary": {
                "posture": _posture(findings),
                "total_findings": len(findings),
                "severity_counts": _severity_counts(findings),
                "policies_evaluated": len(engine_result.loaded_policies),
                "resources_scanned": len(scan_result.resources),
                "attack_path_count": len(attack_paths),
            },
            "findings": findings,
            "attack_paths": attack_paths,
            "not_checked": [
                *(f"{what}: {why}" for what, why in engine_result.scan_errors.items()),
                *(f"Policy {error}" for error in engine_result.skipped),
            ],
            "scanned_at": scan_result.scanned_at.isoformat(),
            "account_id": scan_result.account_id,
        }
    )
    return _latest


@app.post("/scan")
def scan():
    """Run a fresh scan and evaluation, return the results."""
    return _run_scan_and_evaluate()


@app.get("/findings")
def findings():
    """Return the most recent results (may be empty if no scan run yet)."""
    return _latest
