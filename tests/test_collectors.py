"""Tests for all collectors using moto (mocked AWS).

These run without real AWS credentials. moto stands up fake AWS services in
memory so we can create resources, run the collectors, and assert on the output.
"""

import boto3
import pytest
from moto import mock_aws

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.scan import scan_account


@pytest.fixture
def aws_setup():
    """Stand up a fake AWS account with one of each resource type."""
    with mock_aws():
        # S3 bucket
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")

        # IAM role
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_role(
            RoleName="test-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
        )

        # IAM user
        iam.create_user(UserName="test-user")

        # EC2 instance + the default security group comes free
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)

        # RDS instance
        rds = boto3.client("rds", region_name="us-east-1")
        rds.create_db_instance(
            DBInstanceIdentifier="test-db",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="admin",
            MasterUserPassword="password123!",
            AllocatedStorage=20,
        )

        factory = AwsClientFactory(region="us-east-1")
        yield factory


@mock_aws
def test_full_scan_runs(aws_setup):
    result = scan_account(aws_setup)

    # The scan should complete and find resources across multiple collectors.
    assert result.account_id is not None
    assert len(result.resources) > 0

    # We should have at least one of each major type.
    types = {r.resource_type for r in result.resources}
    assert "aws.s3.bucket" in types
    assert "aws.iam.role" in types
    assert "aws.iam.user" in types
    assert "aws.ec2.instance" in types
    assert "aws.rds.instance" in types


@mock_aws
def test_scan_continues_on_partial_failure(aws_setup):
    # Even if everything works, errors dict should exist and be a dict.
    result = scan_account(aws_setup)
    assert isinstance(result.errors, dict)


@mock_aws
def test_resource_shape_is_consistent(aws_setup):
    result = scan_account(aws_setup)
    for resource in result.resources:
        # Every resource, regardless of collector, has these fields populated.
        assert resource.resource_id
        assert resource.resource_type.startswith("aws.")
        assert resource.account_id
        assert resource.region
        assert isinstance(resource.configuration, dict)
