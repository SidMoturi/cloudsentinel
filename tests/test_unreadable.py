"""What can't be read has to be reported, and can't hide or change the rest of the scan."""

import json
import shutil

import boto3
import botocore.client
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel.api import server
from cloudsentinel.cli import main
from cloudsentinel.engine.runner import NothingToCheckError, evaluate
from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.scan import scan_account

needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="OPA isn't installed")


@pytest.fixture
def aws():
    with mock_aws():
        yield


@pytest.fixture
def deny(monkeypatch):
    """deny("GetBucketPolicy", Bucket="x") makes AWS refuse that call for that bucket."""
    denied = []
    real_call = botocore.client.BaseClient._make_api_call

    def call(client, operation_name, arguments):
        for denied_name, region, denied_arguments in denied:
            if (
                operation_name == denied_name
                and region in (None, client.meta.region_name)
                and denied_arguments.items() <= arguments.items()
            ):
                message = "arn:aws:iam::111122223333:user/example is not authorized"
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": message}}, operation_name)
        return real_call(client, operation_name, arguments)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", call)
    return lambda name, region=None, **arguments: denied.append((name, region, arguments))


def make_buckets(*names):
    for name in names:
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=name)


def by_name(result):
    return {resource.name: resource for resource in result.resources}


def test_one_unreadable_setting_loses_only_that_setting(aws, deny):
    make_buckets("open", "locked")
    deny("GetBucketPolicy", Bucket="locked")
    result = scan_account(AwsClientFactory())
    assert result.errors == {"S3 bucket locked: policy": "AccessDenied from GetBucketPolicy"}
    locked = by_name(result)["locked"].configuration
    assert "policy" not in locked and "policy_statements" not in locked
    assert locked["public_access_block"] is None  # still read, and still a problem
    assert by_name(result)["open"].configuration["policy_statements"] == []


def test_unreadable_is_not_the_same_as_not_configured(aws, deny):
    make_buckets("locked")
    deny("GetPublicAccessBlock")
    result = scan_account(AwsClientFactory())
    assert by_name(result)["locked"].context["is_exposed"] is False
    assert "S3 bucket locked: public_access_block" in result.errors


def test_one_region_failing_keeps_the_others(aws, deny):
    boto3.client("ec2", region_name="us-east-1").run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)
    deny("DescribeInstances", region="eu-west-1")
    result = scan_account(AwsClientFactory())
    assert result.counts["ec2_instances"] == 1
    assert result.errors == {"EC2 instances in eu-west-1": "AccessDenied from DescribeInstances"}


def test_a_whole_service_failing_is_reported_without_arns(aws, deny):
    make_buckets("open")
    deny("ListBuckets")
    assert scan_account(AwsClientFactory()).errors == {"s3_buckets": "AccessDenied from ListBuckets"}


def test_unreadable_managed_policy_is_not_called_harmless(aws, deny):
    iam = boto3.client("iam", region_name="us-east-1")
    statement = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    document = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    arn = iam.create_policy(PolicyName="mystery", PolicyDocument=document)["Policy"]["Arn"]
    iam.create_user(UserName="example")
    iam.attach_user_policy(UserName="example", PolicyArn=arn)
    deny("GetPolicyVersion")
    result = scan_account(AwsClientFactory())
    assert result.errors == {"IAM policy mystery": "AccessDenied from GetPolicyVersion"}
    assert by_name(result)["example"].context["blast_radius"] == "unknown"


# ---------- the command and the API say so ----------


@needs_opa
def test_command_and_api_report_what_was_not_checked(aws, deny, monkeypatch, capsys):
    make_buckets("open", "locked")
    deny("GetBucketPolicy", Bucket="locked")
    monkeypatch.setattr(server, "AWS_PROFILE", None)
    latest = server.scan()
    assert latest["not_checked"] == ["S3 bucket locked: policy: AccessDenied from GetBucketPolicy"]
    assert {f["resource_id"] for f in latest["findings"] if f["policy_id"] == "S3.1"} == {
        "arn:aws:s3:::open", "arn:aws:s3:::locked",
    }
    assert main(["evaluate", "--scan"]) == 0
    output = capsys.readouterr().out
    assert "NOT A COMPLETE SCAN: 1 thing" in output and "S3 bucket locked: policy" in output


@needs_opa
@pytest.mark.parametrize("errors, is_clear", [({}, True), ({"s3_buckets": "AccessDenied"}, False)])
def test_no_findings_is_only_an_all_clear_when_complete(tmp_path, capsys, errors, is_clear):
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps({"resources": [], "errors": errors}))
    assert main(["evaluate", "--snapshot", str(snapshot_path)]) == 0
    assert ("No violations found.\n" in capsys.readouterr().out) is is_clear


# ---------- nothing to check is an error ----------


@needs_opa
def test_works_from_any_folder(tmp_path, monkeypatch, capsys):
    (tmp_path / "snapshot.json").write_text(json.dumps({"resources": []}))
    monkeypatch.chdir(tmp_path)
    assert main(["evaluate"]) == 0
    assert "Ran 13 policies" in capsys.readouterr().out


def test_no_policies_is_an_error(tmp_path, capsys):
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps({"resources": []}))
    with pytest.raises(NothingToCheckError):
        evaluate(snapshot_path, tmp_path / "missing")
    assert main(["evaluate", "--snapshot", str(snapshot_path), "--policy-dir", str(tmp_path)]) == 1
    assert "No violations" not in capsys.readouterr().out


@pytest.mark.parametrize("content", ["[]", "{}", '{"resources": null}'])
def test_a_file_that_is_not_a_snapshot_is_an_error(tmp_path, content):
    snapshot_path = tmp_path / "other.json"
    snapshot_path.write_text(content)
    with pytest.raises(NothingToCheckError):
        evaluate(snapshot_path)


def test_unknown_profile_is_an_error(capsys):
    assert main(["scan", "--profile", "does-not-exist"]) == 1
    assert "couldn't scan the account" in capsys.readouterr().err
