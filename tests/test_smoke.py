"""Smoke test: confirms the package structure is intact and importable.

Run with: pytest tests/test_smoke.py
"""

def test_imports():
    from cloudsentinel.scanner.aws_client import AwsClientFactory
    from cloudsentinel.scanner.models import Resource, normalize_tags
    from cloudsentinel.scanner.collectors.s3_collector import collect_buckets

    assert AwsClientFactory is not None
    assert Resource is not None
    assert collect_buckets is not None


def test_normalize_tags():
    from cloudsentinel.scanner.models import normalize_tags

    aws_format = [{"Key": "env", "Value": "prod"}, {"Key": "owner", "Value": "sid"}]
    assert normalize_tags(aws_format) == {"env": "prod", "owner": "sid"}
    assert normalize_tags(None) == {}
    assert normalize_tags([]) == {}


def test_resource_model():
    from cloudsentinel.scanner.models import Resource

    r = Resource(
        resource_id="arn:aws:s3:::test",
        resource_type="aws.s3.bucket",
        account_id="123456789012",
        region="us-east-1",
        name="test",
    )
    assert r.resource_type == "aws.s3.bucket"
    assert r.tags == {}
    assert r.configuration == {}
