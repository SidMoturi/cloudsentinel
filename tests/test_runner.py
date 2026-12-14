"""Tests for the engine runner.

OPA isn't invoked here (it's a separate binary). We test everything around it:
policy loading/validation, the defensive OPA-output parser, and finding
construction. The real OPA execution is exercised manually against a snapshot.
"""

import json
from pathlib import Path

import pytest

from cloudsentinel.engine.models import Severity
from cloudsentinel.engine.runner import OpaError, _parse_opa_output, load_policies


def test_load_real_policies():
    policies, skipped = load_policies(Path("cloudsentinel/policies"))
    assert len(policies) >= 1
    assert not skipped
    assert any(p.id == "S3.1" for p in policies)


def test_load_skips_broken_policy(tmp_path):
    # A valid one
    (tmp_path / "good.yaml").write_text(
        "id: G.1\ntitle: t\ndescription: d\nseverity: low\n"
        "resource_type: aws.s3.bucket\nremediation: r\n"
        "condition:\n  check:\n    path: configuration.x\n    operator: is_true\n"
    )
    # A broken one (missing required fields)
    (tmp_path / "bad.yaml").write_text("id: B.1\ntitle: only a title\n")

    policies, skipped = load_policies(tmp_path)
    assert len(policies) == 1
    assert policies[0].id == "G.1"
    assert len(skipped) == 1
    assert "bad.yaml" in str(skipped[0])


def test_parse_opa_output_with_violations():
    opa_json = json.dumps(
        {
            "result": [
                {
                    "expressions": [
                        {
                            "value": [
                                {"resource_id": "arn:x", "policy_id": "S3.1", "severity": "high"}
                            ]
                        }
                    ]
                }
            ]
        }
    )
    violations = _parse_opa_output(opa_json)
    assert len(violations) == 1
    assert violations[0]["policy_id"] == "S3.1"


def test_parse_opa_output_no_matches():
    # OPA omits "result" entirely when nothing matches.
    assert _parse_opa_output(json.dumps({})) == []


def test_parse_opa_output_empty_result():
    assert _parse_opa_output(json.dumps({"result": []})) == []


def test_parse_opa_output_invalid_json():
    with pytest.raises(OpaError, match="not valid JSON"):
        _parse_opa_output("this is not json {{{")


def test_parse_opa_output_unexpected_shape():
    # value is a dict, not a list -> loud failure, not silent wrong answer.
    bad = json.dumps({"result": [{"expressions": [{"value": {"oops": 1}}]}]})
    with pytest.raises(OpaError, match="Expected violations to be a list"):
        _parse_opa_output(bad)
