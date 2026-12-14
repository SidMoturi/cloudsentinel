"""Normalized resource model.

Every collector (S3, IAM, EC2, etc.) outputs Resource objects with the same shape.
This is what the policy engine consumes. Keeping the shape consistent means a
policy doesn't need to know about AWS API quirks, just about resource attributes.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class Resource(BaseModel):
    """A single AWS resource in normalized form.

    Field notes:
      - resource_id: AWS ARN or unique identifier (e.g., bucket name for S3).
      - resource_type: dotted lowercase string like 'aws.s3.bucket' or 'aws.iam.role'.
      - configuration: the raw AWS API response, kept verbatim so policies can
        inspect anything we didn't normalize explicitly.
      - relationships: IDs of other resources this one references (e.g., a security
        group references its VPC). Used by the graph engine in Week 12.
    """

    resource_id: str
    resource_type: str
    account_id: str
    region: str
    name: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    configuration: dict[str, Any] = Field(default_factory=dict)
    relationships: list[str] = Field(default_factory=list)
    context: dict[str, Any] = Field(default_factory=dict)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def normalize_tags(aws_tags: list[dict[str, str]] | None) -> dict[str, str]:
    """Convert AWS [{'Key': k, 'Value': v}, ...] format to a flat dict."""
    if not aws_tags:
        return {}
    return {tag["Key"]: tag.get("Value", "") for tag in aws_tags}
