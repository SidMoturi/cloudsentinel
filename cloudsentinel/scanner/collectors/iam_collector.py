"""IAM collector.

Pulls IAM roles and users with every policy that gives them permissions: attached,
inline and, for users, through their groups. IAM is the highest-value target for a
CSPM tool because identity misconfigurations (wildcard permissions, unused
credentials, missing MFA) are the most common root cause of cloud breaches.

IAM is a global service, so there's no region to iterate. Everything lives in
one place. But IAM list calls are paginated, so we use paginators throughout.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import unquote

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource, normalize_tags
from cloudsentinel.scanner.reading import READ_ERRORS, describe_error, read_settings


def normalize_document(document: dict | str | None) -> dict | None:
    """A policy document as a dict whose Statement is always a list.

    AWS may send it URL-encoded, and also allows a single statement without a list
    around it. Checks walk a list, so without this they'd skip that statement.
    """
    if isinstance(document, str):
        document = json.loads(unquote(document))
    if isinstance(document, dict) and isinstance(document.get("Statement"), dict):
        return {**document, "Statement": [document["Statement"]]}
    return document


class PolicyReader:
    """Reads the policies of users, roles and groups. Managed policies and groups are
    shared by many identities, so each is fetched once.

    A managed policy that can't be read is kept with document None and recorded in
    errors, because it could be the one that grants admin.
    """

    def __init__(self, iam, errors: dict[str, str]):
        self.iam = iam
        self.errors = errors
        self._managed_documents: dict[str, dict | None] = {}
        self._group_policies: dict[str, list[dict]] = {}

    def attached(self, kind: str, name: str) -> list[dict]:
        """kind is "user", "role" or "group"."""
        pages = self.iam.get_paginator(f"list_attached_{kind}_policies").paginate(
            **{f"{kind.title()}Name": name}
        )
        return [
            {
                "name": policy["PolicyName"],
                "arn": policy["PolicyArn"],
                "document": self._managed_document(policy["PolicyArn"]),
            }
            for page in pages
            for policy in page["AttachedPolicies"]
        ]

    def inline(self, kind: str, name: str) -> list[dict]:
        name_argument = {f"{kind.title()}Name": name}
        read_policy = getattr(self.iam, f"get_{kind}_policy")
        pages = self.iam.get_paginator(f"list_{kind}_policies").paginate(**name_argument)
        return [
            {
                "name": policy_name,
                "document": normalize_document(
                    read_policy(**name_argument, PolicyName=policy_name)["PolicyDocument"]
                ),
            }
            for page in pages
            for policy_name in page["PolicyNames"]
        ]

    def from_groups(self, user_name: str) -> list[dict]:
        """Every policy the user gets through a group, each with the group's name."""
        pages = self.iam.get_paginator("list_groups_for_user").paginate(UserName=user_name)
        group_names = [group["GroupName"] for page in pages for group in page["Groups"]]
        policies = []
        for group_name in group_names:
            if group_name not in self._group_policies:
                self._group_policies[group_name] = [
                    {**policy, "group": group_name}
                    for policy in self.attached("group", group_name) + self.inline("group", group_name)
                ]
            policies += self._group_policies[group_name]
        return policies

    def _managed_document(self, policy_arn: str) -> dict | None:
        """The active version of a managed policy: one call to find it, one to fetch it."""
        if policy_arn not in self._managed_documents:
            try:
                version_id = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
                version = self.iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
                self._managed_documents[policy_arn] = normalize_document(
                    version["PolicyVersion"]["Document"]
                )
            except READ_ERRORS as error:
                self.errors[f"IAM policy {policy_arn.rsplit('/', 1)[-1]}"] = describe_error(error)
                self._managed_documents[policy_arn] = None
        return self._managed_documents[policy_arn]


def collect_roles(factory: AwsClientFactory, errors: dict[str, str]) -> list[Resource]:
    """Return one Resource per IAM role, including its inline and attached policies."""
    iam = factory.get_client("iam")
    account_id = factory.account_id()
    policies = PolicyReader(iam, errors)
    profiles = read_settings(
        {"by_role": lambda: _instance_profiles_by_role(iam)}, errors, "IAM instance profiles"
    )

    resources: list[Resource] = []
    for page in iam.get_paginator("list_roles").paginate():
        for role in page["Roles"]:
            role_name = role["RoleName"]
            configuration = {
                "path": role.get("Path"),
                "create_date": role["CreateDate"].isoformat(),
                # Who can assume this role.
                "trust_policy": normalize_document(role.get("AssumeRolePolicyDocument")),
                "max_session_duration": role.get("MaxSessionDuration"),
                **read_settings(
                    {
                        "attached_policies": lambda: policies.attached("role", role_name),
                        "inline_policies": lambda: policies.inline("role", role_name),
                    },
                    errors,
                    f"IAM role {role_name}",
                ),
            }
            if "by_role" in profiles:
                # EC2 instances name a profile, not a role, and the two can have different names.
                configuration["instance_profile_arns"] = profiles["by_role"].get(role_name, [])

            resources.append(
                Resource(
                    resource_id=role["Arn"],
                    resource_type="aws.iam.role",
                    account_id=account_id,
                    region="global",
                    name=role_name,
                    tags=normalize_tags(role.get("Tags")),
                    configuration=configuration,
                )
            )
    return resources


def collect_users(factory: AwsClientFactory, errors: dict[str, str]) -> list[Resource]:
    """Return one Resource per IAM user, including policies, MFA status and access keys."""
    iam = factory.get_client("iam")
    account_id = factory.account_id()
    policies = PolicyReader(iam, errors)

    resources: list[Resource] = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            user_name = user["UserName"]
            subject = f"IAM user {user_name}"
            password_last_used = user.get("PasswordLastUsed")
            settings = read_settings(
                {
                    "mfa_enabled": lambda: bool(
                        iam.list_mfa_devices(UserName=user_name)["MFADevices"]
                    ),
                    "access_keys": lambda: _access_keys(iam, user_name, errors, subject),
                    "attached_policies": lambda: policies.attached("user", user_name),
                    "inline_policies": lambda: policies.inline("user", user_name),
                    "group_policies": lambda: policies.from_groups(user_name),
                },
                errors,
                subject,
            )
            if "access_keys" in settings:
                settings["access_key_count"] = len(settings["access_keys"])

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
                            password_last_used.isoformat() if password_last_used else None
                        ),
                        "password_idle_days": (
                            _days_since(password_last_used) if password_last_used else None
                        ),
                        **settings,
                    },
                )
            )
    return resources


def _days_since(moment: datetime) -> int:
    return (datetime.now(timezone.utc) - moment).days


def _access_keys(iam, user_name: str, errors: dict[str, str], subject: str) -> list[dict]:
    """Each key with its age, and how long since it was last used. A key that was never used
    has been idle since it was made. idle_days is missing if AWS wouldn't say."""
    keys = []
    for key in iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]:
        key_id, created = key["AccessKeyId"], key["CreateDate"]

        def idle_days(key_id=key_id, created=created) -> int:
            usage = iam.get_access_key_last_used(AccessKeyId=key_id)["AccessKeyLastUsed"]
            return _days_since(usage.get("LastUsedDate") or created)

        keys.append(
            {
                "id": key_id,
                "status": key["Status"],
                "created": created.isoformat(),
                "age_days": _days_since(created),
                **read_settings({"idle_days": idle_days}, errors, f"{subject}, access key"),
            }
        )
    return keys


def _instance_profiles_by_role(iam) -> dict[str, list[str]]:
    """Role name to the ARNs of the instance profiles that hold it."""
    arns_by_role: dict[str, list[str]] = {}
    for page in iam.get_paginator("list_instance_profiles").paginate():
        for profile in page["InstanceProfiles"]:
            for role in profile["Roles"]:
                arns_by_role.setdefault(role["RoleName"], []).append(profile["Arn"])
    return arns_by_role
