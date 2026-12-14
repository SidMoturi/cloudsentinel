"""Risk scorer.

Turns a finding's flat policy severity into a contextual 1-10 score using the
resource's context signals (exposure, sensitivity, blast radius). See
docs/risk_scoring.md for the design and rationale.

The model is additive with one combination bonus, and every score carries a
breakdown of its contributions so it is never a black box.
"""

from __future__ import annotations

from cloudsentinel.engine.models import Finding, Severity

# Base points by policy severity (the anchor the context adjusts).
_BASE_BY_SEVERITY = {
    Severity.critical: 8,
    Severity.high: 6,
    Severity.medium: 4,
    Severity.low: 2,
}

_EXPOSED_POINTS = 2
_SENSITIVE_POINTS = 1
_BLAST_RADIUS_POINTS = 1
_COMBO_BONUS = 1  # exposed AND sensitive

_MIN_SCORE = 1
_MAX_SCORE = 10


def score_finding(finding: Finding, resource_context: dict) -> tuple[int, list[str]]:
    """Compute (score, breakdown) for a finding given its resource's context.

    resource_context is the dict stamped on the resource at scan time:
    {is_exposed, is_sensitive, blast_radius}.
    """
    base = _BASE_BY_SEVERITY[finding.severity]
    breakdown = [f"{finding.severity.value} base ({base})"]
    score = base

    exposed = bool(resource_context.get("is_exposed"))
    sensitive = bool(resource_context.get("is_sensitive"))
    high_blast = resource_context.get("blast_radius") == "high"

    if exposed:
        score += _EXPOSED_POINTS
        breakdown.append(f"exposed ({_EXPOSED_POINTS})")
    if sensitive:
        score += _SENSITIVE_POINTS
        breakdown.append(f"sensitive ({_SENSITIVE_POINTS})")
    if high_blast:
        score += _BLAST_RADIUS_POINTS
        breakdown.append(f"high blast radius ({_BLAST_RADIUS_POINTS})")
    if exposed and sensitive:
        score += _COMBO_BONUS
        breakdown.append(f"exposed&sensitive bonus ({_COMBO_BONUS})")

    score = max(_MIN_SCORE, min(_MAX_SCORE, score))
    return score, breakdown
