"""Reading from AWS without hiding what couldn't be read.

A setting that can't be read is recorded as an error and left out of the resource. It must never look like "not
configured" (a false alarm) or take the rest of the scan down with it (a false all-clear).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource

# What AWS or the connection can raise. Anything else is a bug here, and shouldn't be swallowed.
READ_ERRORS = (ClientError, BotoCoreError)


def describe_error(error: Exception) -> str:
    """Short, and without the ARNs that AWS puts in its messages."""
    if isinstance(error, ClientError):
        return f"{error.response['Error']['Code']} from {error.operation_name}"
    return type(error).__name__


def read_settings(
    readers: dict[str, Callable[[], Any]], errors: dict[str, str], subject: str
) -> dict[str, Any]:
    """Call each reader. One that fails is recorded, and its setting is missing from the result."""
    settings = {}
    for setting_name, reader in readers.items():
        try:
            settings[setting_name] = reader()
        except READ_ERRORS as error:
            errors[f"{subject}: {setting_name}"] = describe_error(error)
    return settings


def enabled_regions(factory: AwsClientFactory) -> list[str]:
    response = factory.get_client("ec2").describe_regions(AllRegions=False)
    return [region["RegionName"] for region in response["Regions"]]


def collect_by_region(
    factory: AwsClientFactory,
    errors: dict[str, str],
    subject: str,
    collect_region: Callable[[str], Iterable[Resource]],
) -> list[Resource]:
    """Run collect_region for every enabled region. One that fails doesn't lose the others."""
    resources: list[Resource] = []
    for region in enabled_regions(factory):
        try:
            resources.extend(collect_region(region))
        except READ_ERRORS as error:
            errors[f"{subject} in {region}"] = describe_error(error)
    return resources
