"""The only AWS calls `cloudsentinel reach` can make, enforced on the session itself.

One hook sees every call before it's sent, including the ones botocore makes by itself while signing in, and stops
anything not listed here. The list must match docs/CLOUD_REACH.md in agentscan, section 2, and a test checks that it does.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

import boto3
import botocore.session
from botocore.config import Config

from cloudsentinel import __version__

# (service, call): why. Service names are botocore's, which for these are the same as IAM's.
CALL_LIST = {
    ("sts", "GetCallerIdentity"): "Confirm the account before anything else",
    ("sts", "GetAccessKeyInfo"): "Which account a key belongs to",
    ("iam", "GetAccessKeyLastUsed"): "Which user owns a key",
    ("iam", "GetAccountAuthorizationDetails"): "Users, groups, roles, policies, trust rules and instance profiles",
    ("iam", "SimulatePrincipalPolicy"): "Ask AWS what an identity may do, without doing it",
    ("iam", "GetContextKeysForPrincipalPolicy"): "Which conditions the answer depends on",
    ("ec2", "DescribeRegions"): "Which regions to look in",
    ("s3", "ListBuckets"): "Buckets",
    ("s3", "GetBucketPolicy"): "Who a bucket's own policy lets in",
    ("s3", "GetBucketTagging"): "Which buckets are tagged as sensitive",
    ("secretsmanager", "ListSecrets"): "Secret names, never their values",
    ("secretsmanager", "GetResourcePolicy"): "Who a secret's own policy lets in",
    ("rds", "DescribeDBInstances"): "Databases",
    ("rds", "DescribeDBClusters"): "Database clusters",
    ("sso", "GetRoleCredentials"): "How the SSO audit profile signs in",
}
SSO_SIGN_IN = ("sso", "GetRoleCredentials")
# IAM's name for a call, where it differs from the API's. ListBuckets is allowed by s3:ListAllMyBuckets.
PERMISSION_NAMES = {("s3", "ListBuckets"): "s3:ListAllMyBuckets"}

# The ways botocore may sign in. Assuming a role, running a program, and asking the machine or a container for a login
# are taken out of the chain, so a profile that slipped through the checks still can't use them.
KEPT_SIGN_IN_METHODS = frozenset({"sso", "shared-credentials-file", "login", "config-file"})


def permission_name(call: tuple[str, str]) -> str:
    return PERMISSION_NAMES.get(call, f"{call[0]}:{call[1]}")


class CallNotAllowed(Exception):
    """A call that isn't on the list. This is a bug if it ever happens, and the call is never sent."""


class CallLimitReached(Exception):
    pass


class TimeLimitReached(Exception):
    pass


@dataclass
class CallGuard:
    allowed: frozenset[tuple[str, str]]
    max_calls: int
    deadline: float  # time.monotonic()
    made: int = 0
    log: list[str] = field(default_factory=list)  # every call that was sent, in order

    def check(self, model, **_) -> None:
        call = (model.service_model.service_name, model.name)
        if call not in self.allowed:
            raise CallNotAllowed(permission_name(call))
        if self.made >= self.max_calls:
            raise CallLimitReached(permission_name(call))
        if time.monotonic() > self.deadline:
            raise TimeLimitReached(permission_name(call))
        self.made += 1
        self.log.append(permission_name(call))


def remove_aws_environment() -> None:
    """Keys or a profile in the environment must never be picked up instead of the audit profile."""
    for name in [name for name in os.environ if name.startswith("AWS_")]:
        del os.environ[name]
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"


def guarded_session(profile_name: str, region: str, guard: CallGuard, config_file: str, credentials_file: str) -> boto3.Session:
    """A session for the audit profile, with the guard on before any client exists."""
    session = botocore.session.Session()
    session.set_config_variable("config_file", config_file)
    session.set_config_variable("credentials_file", credentials_file)
    session.set_config_variable("profile", profile_name)
    session.set_config_variable("region", region)
    session.set_config_variable("ignore_configured_endpoint_urls", True)  # no call may be sent somewhere else
    session.set_config_variable("ec2_metadata_disabled", True)
    session.register("before-call", guard.check)
    resolver = session.get_component("credential_provider")
    for provider in list(resolver.providers):
        if provider.METHOD not in KEPT_SIGN_IN_METHODS:
            resolver.remove(provider.METHOD)
    return boto3.Session(botocore_session=session)


CLIENT_CONFIG = Config(
    retries={"max_attempts": 4, "mode": "standard"},  # the simulator and IAM share the account's rate limits
    connect_timeout=5,
    read_timeout=30,
    user_agent_extra=f"cloudsentinel-reach/{__version__}",
)
