"""AWS session and client factory.

Centralizes how the scanner gets AWS clients. Every collector calls get_client()
instead of creating its own boto3.client(), which means we can swap credentials,
add cross-account assume-role logic, or mock clients in tests in one place.
"""

from __future__ import annotations

import boto3
from botocore.config import Config

from cloudsentinel import __version__

_DEFAULT_RETRY_CONFIG = Config(
    retries={"max_attempts": 5, "mode": "adaptive"},
    user_agent_extra=f"cloudsentinel/{__version__}",
)


class AwsClientFactory:
    """Creates boto3 clients for a single AWS account.

    For multi-account scanning later, we'll subclass this with assume-role logic.
    For now it just uses the default credential chain (env vars, ~/.aws/credentials,
    instance profile, etc.).
    """

    def __init__(self, profile_name: str | None = None, region: str = "us-east-1"):
        self.profile_name = profile_name
        self.region = region
        self._session = boto3.Session(profile_name=profile_name, region_name=region)

    def get_client(self, service: str, region: str | None = None):
        """Return a boto3 client for the given AWS service."""
        return self._session.client(
            service,
            region_name=region or self.region,
            config=_DEFAULT_RETRY_CONFIG,
        )

    def get_resource(self, service: str, region: str | None = None):
        """Return a boto3 resource (higher-level API) for the given AWS service."""
        return self._session.resource(
            service,
            region_name=region or self.region,
        )

    def account_id(self) -> str:
        """Return the AWS account ID for the current credentials."""
        return self.get_client("sts").get_caller_identity()["Account"]
