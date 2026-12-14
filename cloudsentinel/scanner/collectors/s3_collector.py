"""S3 bucket collector.

Pulls every S3 bucket in the account plus the configuration details that policies
will care about: public access settings, encryption, versioning, logging, ACLs.

S3 is a global service (buckets are not regional from the API perspective), but
each bucket lives in a region. We list buckets once, then per-bucket fetch
configuration which requires the correct regional client.
"""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource, normalize_tags


def collect_buckets(factory: AwsClientFactory) -> list[Resource]:
    """Return one Resource per S3 bucket in the account."""
    s3 = factory.get_client("s3")
    account_id = factory.account_id()

    response = s3.list_buckets()
    buckets = response.get("Buckets", [])

    resources: list[Resource] = []
    for bucket in buckets:
        name = bucket["Name"]
        region = _get_bucket_region(s3, name)
        # Use a regional client for per-bucket calls. Some configs (PublicAccessBlock)
        # need the regional endpoint to avoid redirect errors.
        regional_client = factory.get_client("s3", region=region)
        config = _get_bucket_config(regional_client, name)

        resources.append(
            Resource(
                resource_id=f"arn:aws:s3:::{name}",
                resource_type="aws.s3.bucket",
                account_id=account_id,
                region=region,
                name=name,
                tags=config.pop("_tags", {}),
                configuration={
                    "creation_date": bucket["CreationDate"].isoformat(),
                    **config,
                },
            )
        )
    return resources


def _get_bucket_region(s3_client, bucket_name: str) -> str:
    """S3's get_bucket_location returns None for us-east-1, so normalize that."""
    try:
        location = s3_client.get_bucket_location(Bucket=bucket_name)
        return location.get("LocationConstraint") or "us-east-1"
    except ClientError:
        return "us-east-1"


def _get_bucket_config(s3_client, bucket_name: str) -> dict:
    """Fetch the configuration policies care about. Each call is wrapped because
    AWS returns errors when a configuration doesn't exist (e.g., 'NoSuchBucketPolicy')
    instead of returning an empty result. We treat those errors as 'not configured'.
    """
    config: dict = {}

    config["public_access_block"] = _safe_call(
        lambda: s3_client.get_public_access_block(Bucket=bucket_name)["PublicAccessBlockConfiguration"]
    )
    config["encryption"] = _safe_call(
        lambda: s3_client.get_bucket_encryption(Bucket=bucket_name)["ServerSideEncryptionConfiguration"]
    )
    config["versioning"] = _safe_call(
        lambda: s3_client.get_bucket_versioning(Bucket=bucket_name)
    )
    config["logging"] = _safe_call(
        lambda: s3_client.get_bucket_logging(Bucket=bucket_name).get("LoggingEnabled")
    )
    config["policy"] = _safe_call(
        lambda: s3_client.get_bucket_policy(Bucket=bucket_name).get("Policy")
    )
    # Parse the raw policy JSON string into a list of statements so policies can
    # inspect them directly. Statement can be a single object or a list; normalize
    # to always be a list. Empty list when there's no bucket policy.
    config["policy_statements"] = _parse_policy_statements(config["policy"])
    config["acl"] = _safe_call(
        lambda: s3_client.get_bucket_acl(Bucket=bucket_name)
    )
    tags = _safe_call(lambda: s3_client.get_bucket_tagging(Bucket=bucket_name).get("TagSet"))
    config["_tags"] = normalize_tags(tags) if tags else {}

    return config


def _parse_policy_statements(policy_json: str | None) -> list:
    """Parse a bucket policy JSON string into a normalized list of statements."""
    if not policy_json:
        return []
    try:
        doc = json.loads(policy_json)
    except (json.JSONDecodeError, TypeError):
        return []
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        return [statements]
    return statements if isinstance(statements, list) else []


def _safe_call(fn):
    """Run an AWS API call and return None if the resource doesn't exist or
    isn't configured. Re-raise other errors so we don't swallow real problems
    (auth failures, throttling, etc.)."""
    try:
        return fn()
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in {
            "NoSuchBucketPolicy",
            "NoSuchPublicAccessBlockConfiguration",
            "ServerSideEncryptionConfigurationNotFoundError",
            "NoSuchTagSet",
        }:
            return None
        raise
