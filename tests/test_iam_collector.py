"""Admin access has to be found however it's granted. All against mocked AWS."""

import json
import shutil
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from cloudsentinel.engine.runner import evaluate
from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.collectors import iam_collector
from cloudsentinel.scanner.scan import scan_account

ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}
EC2_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        },
    }
)


def document(statement):
    return json.dumps({"Version": "2012-10-17", "Statement": statement})


@pytest.fixture
def iam():
    with mock_aws():
        yield boto3.client("iam", region_name="us-east-1")


@pytest.mark.skipif(shutil.which("opa") is None, reason="OPA isn't installed")
def test_finds_admins_however_they_got_it(iam, tmp_path):
    managed = iam.create_policy(PolicyName="admin", PolicyDocument=document([ADMIN]))["Policy"]["Arn"]
    iam.create_role(RoleName="role-list", AssumeRolePolicyDocument=EC2_TRUST)
    iam.put_role_policy(RoleName="role-list", PolicyName="p", PolicyDocument=document([ADMIN]))
    iam.create_role(RoleName="role-single-statement", AssumeRolePolicyDocument=EC2_TRUST)
    iam.put_role_policy(
        RoleName="role-single-statement", PolicyName="p", PolicyDocument=document(ADMIN)
    )
    iam.create_role(RoleName="role-managed", AssumeRolePolicyDocument=EC2_TRUST)
    iam.attach_role_policy(RoleName="role-managed", PolicyArn=managed)
    for name in ("user-managed", "user-inline", "user-group", "user-plain"):
        iam.create_user(UserName=name)
    iam.attach_user_policy(UserName="user-managed", PolicyArn=managed)
    iam.put_user_policy(UserName="user-inline", PolicyName="p", PolicyDocument=document(ADMIN))
    iam.create_group(GroupName="admins")
    iam.put_group_policy(GroupName="admins", PolicyName="p", PolicyDocument=document([ADMIN]))
    iam.add_user_to_group(GroupName="admins", UserName="user-group")

    result = scan_account(AwsClientFactory())
    assert result.errors == {}
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps(result.to_dict(), default=str))
    admins = {f.resource_id.rsplit("/")[-1] for f in evaluate(snapshot_path).findings if f.policy_id == "IAM.1"}
    expected = {
        "role-list", "role-single-statement", "role-managed", "user-managed", "user-inline", "user-group",
    }
    assert admins == expected
    high = {r.name for r in result.resources if r.context["blast_radius"] == "high"}
    assert high == expected


def test_single_trust_statement_becomes_a_list(iam):
    iam.create_role(RoleName="example", AssumeRolePolicyDocument=EC2_TRUST)
    (role,) = iam_collector.collect_roles(AwsClientFactory(), {})
    assert role.configuration["trust_policy"]["Statement"][0]["Action"] == "sts:AssumeRole"


def test_role_lists_its_instance_profiles(iam):
    iam.create_role(RoleName="example", AssumeRolePolicyDocument=EC2_TRUST)
    profile = iam.create_instance_profile(InstanceProfileName="different-name")["InstanceProfile"]
    iam.add_role_to_instance_profile(InstanceProfileName="different-name", RoleName="example")
    (role,) = iam_collector.collect_roles(AwsClientFactory(), {})
    assert role.configuration["instance_profile_arns"] == [profile["Arn"]]


@pytest.mark.parametrize(
    "usage, expected", [({}, 200), ({"LastUsedDate": timedelta(days=3)}, 3)], ids=["never used", "used"]
)
def test_idle_days(iam, usage, expected):
    """A service account whose key is in use isn't idle, even though it never had a password."""
    now = datetime.now(timezone.utc)

    class FakeIam:
        def list_access_keys(self, UserName):
            created = now - timedelta(days=200)
            return {"AccessKeyMetadata": [
                {"AccessKeyId": "FAKEKEYFORTESTS", "Status": "Active", "CreateDate": created}
            ]}

        def get_access_key_last_used(self, AccessKeyId):
            return {"AccessKeyLastUsed": {name: now - ago for name, ago in usage.items()}}

    (key,) = iam_collector._access_keys(FakeIam(), "example", {}, "IAM user example")
    assert (key["age_days"], key["idle_days"]) == (200, expected)
