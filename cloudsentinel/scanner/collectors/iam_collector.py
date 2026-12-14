"""IAM collector.

Pulls IAM roles, users, and their attached policies. IAM is the highest-value
target for a CSPM tool because identity misconfigurations (wildcard permissions,
unused credentials, missing MFA) are the most common root cause of cloud breaches.

IAM is a global service, so there's no region to iterate. Everything lives in
one place. But IAM list calls are paginated, so we use paginators throughout.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import unquote

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource, normalize_tags


# Cache of managed-policy documents keyed by policy ARN, so the same AWS-managed
# policy (e.g. AdministratorAccess attached to many roles) is fetched only once
# per scan. Reset at the start of each collect_roles/collect_users pass.
_policy_doc_cache: dict[str, dict | None] = {}


def _get_managed_policy_document(iam, policy_arn: str) -> dict | None:
    """Fetch the default-version document of an attached managed policy.

    Managed policies are versioned; only one version is the default (active) one.
    So this is two calls: get_policy to find the default version id, then
    get_policy_version to fetch that version's document. Results are cached by
    ARN because the same managed policy is often attached to many principals.
    """
    if policy_arn in _policy_doc_cache:
        return _policy_doc_cache[policy_arn]

    try:
        meta = iam.get_policy(PolicyArn=policy_arn)["Policy"]
        default_version = meta["DefaultVersionId"]
        version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=default_version)
        document = version["PolicyVersion"]["Document"]
        # Document may arrive URL-encoded as a string; decode to a dict.
        if isinstance(document, str):
            document = json.loads(unquote(document))
        _policy_doc_cache[policy_arn] = document
        return document
    except Exception:
        # If we can't fetch it (permissions, deleted mid-scan), cache None so we
        # don't retry, and let the policy engine treat it as "document unknown".
        _policy_doc_cache[policy_arn] = None
        return None


def collect_roles(factory: AwsClientFactory) -> list[Resource]:
    """Return one Resource per IAM role, including its inline and attached policies."""
    _policy_doc_cache.clear()
    iam = factory.get_client("iam")
    account_id = factory.account_id()

    resources: list[Resource] = []
    paginator = iam.get_paginator("list_roles")
    for page in paginator.paginate():
        for role in page["Roles"]:
            role_name = role["RoleName"]

            # The trust policy (who can assume this role) comes URL-encoded in
            # the list response. Decode it so policies can inspect it directly.
            trust_policy = role.get("AssumeRolePolicyDocument")
            if isinstance(trust_policy, str):
                trust_policy = json.loads(unquote(trust_policy))

            attached = _get_attached_role_policies(iam, role_name)
            inline = _get_inline_role_policies(iam, role_name)

            resources.append(
                Resource(
                    resource_id=role["Arn"],
                    resource_type="aws.iam.role",
                    account_id=account_id,
                    region="global",
                    name=role_name,
                    tags=normalize_tags(role.get("Tags")),
                    configuration={
                        "path": role.get("Path"),
                        "create_date": role["CreateDate"].isoformat(),
                        "trust_policy": trust_policy,
                        "attached_policies": attached,
                        "inline_policies": inline,
                        "max_session_duration": role.get("MaxSessionDuration"),
                    },
                )
            )
    return resources


def collect_users(factory: AwsClientFactory) -> list[Resource]:
    """Return one Resource per IAM user, including MFA status and access keys."""
    iam = factory.get_client("iam")
    account_id = factory.account_id()

    resources: list[Resource] = []
    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            user_name = user["UserName"]

            mfa_devices = iam.list_mfa_devices(UserName=user_name).get("MFADevices", [])
            access_keys = iam.list_access_keys(UserName=user_name).get("AccessKeyMetadata", [])
            attached = _get_attached_user_policies(iam, user_name)

            resources.append(
                Resource(
                    resource_id=user["Arn"],
                    resource_type="aws.iam.user",
                    account_id=account_id,
                    region="global",
                    name=user_name,
                    tags=normalize_tags(user.get("Tags")),
                    configuration={
                        "create_date": user["CreateDate"].isoformat(),
                        "password_last_used": (
                            user["PasswordLastUsed"].isoformat()
                            if user.get("PasswordLastUsed")
                            else None
                        ),
                        "mfa_enabled": len(mfa_devices) > 0,
                        "access_key_count": len(access_keys),
                        "access_keys": [
                            {
                                "id": k["AccessKeyId"],
                                "status": k["Status"],
                                "created": k["CreateDate"].isoformat(),
                                "age_days": (
                                    datetime.now(timezone.utc) - k["CreateDate"]
                                ).days,
                            }
                            for k in access_keys
                        ],
                        "attached_policies": attached,
                    },
                )
            )
    return resources


def _get_attached_role_policies(iam, role_name: str) -> list[dict]:
    policies = []
    paginator = iam.get_paginator("list_attached_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for p in page["AttachedPolicies"]:
            policies.append(
                {
                    "name": p["PolicyName"],
                    "arn": p["PolicyArn"],
                    "document": _get_managed_policy_document(iam, p["PolicyArn"]),
                }
            )
    return policies


def _get_inline_role_policies(iam, role_name: str) -> list[dict]:
    policies = []
    paginator = iam.get_paginator("list_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for policy_name in page["PolicyNames"]:
            doc = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
            policies.append({"name": policy_name, "document": doc["PolicyDocument"]})
    return policies


def _get_attached_user_policies(iam, user_name: str) -> list[dict]:
    policies = []
    paginator = iam.get_paginator("list_attached_user_policies")
    for page in paginator.paginate(UserName=user_name):
        for p in page["AttachedPolicies"]:
            policies.append(
                {
                    "name": p["PolicyName"],
                    "arn": p["PolicyArn"],
                    "document": _get_managed_policy_document(iam, p["PolicyArn"]),
                }
            )
    return policies
