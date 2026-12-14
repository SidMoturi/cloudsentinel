"""Every policy, run by the real OPA against one resource it must flag and one it must not."""

import json
import shutil

import pytest

from cloudsentinel.engine.runner import evaluate, load_policies, POLICY_DIR

needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="OPA isn't installed")

ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}
READ_ONE = {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::example/*"}
BLOCKED = dict.fromkeys(
    ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"), True
)


def policies(statement):
    return [{"name": "example", "document": {"Statement": [statement]}}]


def rule(from_port, to_port, protocol="tcp", open_to_world=True):
    return {
        "ingress_rules": [
            {
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "open_to_world": open_to_world,
            }
        ]
    }


def bucket_policy(principal):
    return {"policy_statements": [{"Effect": "Allow", "Principal": principal}]}


def key(status="Active", age_days=10, idle_days=1):
    return {"access_keys": [{"status": status, "age_days": age_days, "idle_days": idle_days}]}


BUCKET, ROLE, USER = "aws.s3.bucket", "aws.iam.role", "aws.iam.user"
GROUP, DATABASE = "aws.ec2.security_group", "aws.rds.instance"

# (policy, resource type, configuration it must flag, configuration it must not)
CASES = [
    ("S3.1", BUCKET, {"public_access_block": None}, {"public_access_block": BLOCKED}),
    (
        "S3.1",
        BUCKET,
        {"public_access_block": {**BLOCKED, "BlockPublicPolicy": False}},
        {},  # couldn't be read
    ),
    ("S3.2", BUCKET, bucket_policy("*"), bucket_policy({"AWS": "arn:aws:iam::111122223333:root"})),
    ("S3.2", BUCKET, bucket_policy({"AWS": "*"}), bucket_policy({"Service": "example.amazonaws.com"})),
    (
        "S3.2",
        BUCKET,
        bucket_policy({"AWS": ["*"]}),
        bucket_policy({"AWS": ["arn:aws:iam::111122223333:root"]}),
    ),
    ("S3.3", BUCKET, {"logging": None}, {"logging": {"TargetBucket": "example-logs"}}),
    ("IAM.1", ROLE, {"inline_policies": policies(ADMIN)}, {"inline_policies": policies(READ_ONE)}),
    ("IAM.1", ROLE, {"attached_policies": policies(ADMIN)}, {"attached_policies": policies(READ_ONE)}),
    ("IAM.1", USER, {"inline_policies": policies(ADMIN)}, {"inline_policies": policies(READ_ONE)}),
    ("IAM.1", USER, {"attached_policies": policies(ADMIN)}, {"attached_policies": policies(READ_ONE)}),
    ("IAM.1", USER, {"group_policies": policies(ADMIN)}, {"group_policies": policies(READ_ONE)}),
    ("IAM.2", USER, {"mfa_enabled": False}, {"mfa_enabled": True}),
    ("IAM.3", USER, key(age_days=91), key(age_days=90)),
    ("IAM.3", USER, key(age_days=91), key(age_days=91, status="Inactive")),
    ("IAM.4", USER, key(idle_days=45), key(idle_days=44)),
    ("IAM.4", USER, key(idle_days=45), key(idle_days=45, status="Inactive")),
    ("IAM.4", USER, {"password_idle_days": 45}, {"password_idle_days": None, **key()}),
    ("SG.1", GROUP, rule(22, 22), rule(22, 22, open_to_world=False)),
    ("SG.1", GROUP, rule(0, 65535), rule(443, 443)),
    ("SG.2", GROUP, rule(3389, 3389), rule(443, 443)),
    ("SG.3", GROUP, rule(5432, 5432), rule(443, 443)),
    ("SG.4", GROUP, rule(None, None, "-1"), rule(None, None, "-1", open_to_world=False)),
    ("RDS.1", DATABASE, {"publicly_accessible": True}, {"publicly_accessible": False}),
]


def flagged(tmp_path, resources):
    """{policy id: resource ids it flagged}"""
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps({"resources": resources}))
    found = {}
    for finding in evaluate(snapshot_path).findings:
        found.setdefault(finding.policy_id, set()).add(finding.resource_id)
    return found


@needs_opa
@pytest.mark.parametrize("policy_id, resource_type, bad, safe", CASES)
def test_policy_flags_bad_and_not_safe(tmp_path, policy_id, resource_type, bad, safe):
    resources = [
        {"resource_id": name, "resource_type": resource_type, "configuration": configuration}
        for name, configuration in (("bad", bad), ("safe", safe))
    ]
    assert flagged(tmp_path, resources).get(policy_id) == {"bad"}


@needs_opa
def test_default_security_group_policy(tmp_path):
    def group(resource_id, name, rule_count):
        counts = {"ingress_rule_count": rule_count, "egress_rule_count": 0}
        return {"resource_id": resource_id, "resource_type": GROUP, "name": name, "configuration": counts}

    resources = [group("bad", "default", 1), group("empty", "default", 0), group("other", "web", 1)]
    assert flagged(tmp_path, resources)["SG.5"] == {"bad"}


def test_every_policy_has_a_case():
    loaded, skipped = load_policies(POLICY_DIR)
    assert not skipped
    assert {policy.id for policy in loaded} == {case[0] for case in CASES} | {"SG.5"}
