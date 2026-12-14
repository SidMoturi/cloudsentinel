"""Tests for the risk scorer and context signals."""

from cloudsentinel.engine.models import Finding, Severity
from cloudsentinel.engine.scorer import score_finding
from cloudsentinel.scanner.context_signals import compute_signals
from cloudsentinel.scanner.models import Resource


def _finding(severity):
    return Finding(snapshot_id="s", resource_id="r", policy_id="P.1", severity=severity)


def test_base_score_no_context():
    score, breakdown = score_finding(_finding(Severity.high), {})
    assert score == 6
    assert breakdown == ["high base (6)"]


def test_exposed_adds_two():
    score, breakdown = score_finding(_finding(Severity.high), {"is_exposed": True})
    assert score == 8
    assert "exposed (2)" in breakdown


def test_exposed_and_sensitive_gets_combo_bonus():
    score, breakdown = score_finding(
        _finding(Severity.high), {"is_exposed": True, "is_sensitive": True}
    )
    # 6 base + 2 exposed + 1 sensitive + 1 combo = 10
    assert score == 10
    assert any("bonus" in b for b in breakdown)


def test_score_capped_at_ten():
    score, _ = score_finding(
        _finding(Severity.critical),
        {"is_exposed": True, "is_sensitive": True, "blast_radius": "high"},
    )
    # 8 + 2 + 1 + 1 + 1 = 13 -> capped at 10
    assert score == 10


def test_low_severity_stays_low_without_context():
    score, _ = score_finding(_finding(Severity.low), {})
    assert score == 2


def test_signal_exposed_public_bucket():
    r = Resource(
        resource_id="arn:aws:s3:::b", resource_type="aws.s3.bucket",
        account_id="1", region="us-east-1",
        configuration={"public_access_block": None},
    )
    signals = compute_signals(r)
    assert signals["is_exposed"] is True


def test_signal_not_exposed_locked_bucket():
    r = Resource(
        resource_id="arn:aws:s3:::b", resource_type="aws.s3.bucket",
        account_id="1", region="us-east-1",
        configuration={"public_access_block": {
            "BlockPublicAcls": True, "BlockPublicPolicy": True,
            "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
        }},
    )
    assert compute_signals(r)["is_exposed"] is False


def test_signal_sensitive_from_prod_tag():
    r = Resource(
        resource_id="arn:aws:s3:::b", resource_type="aws.s3.bucket",
        account_id="1", region="us-east-1",
        tags={"Environment": "production"},
    )
    assert compute_signals(r)["is_sensitive"] is True


def test_signal_high_blast_radius_admin_role():
    r = Resource(
        resource_id="arn:aws:iam::1:role/admin", resource_type="aws.iam.role",
        account_id="1", region="global",
        configuration={"attached_policies": [
            {"name": "Admin", "arn": "x", "document": {
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
            }}
        ]},
    )
    assert compute_signals(r)["blast_radius"] == "high"
