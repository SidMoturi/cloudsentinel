"""What's in the account: IAM, buckets, secrets and databases. Every call is on the call list.

A part that couldn't be read is recorded, never left out quietly, because a missing bucket list must not read as
"no buckets".
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import unquote

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.reach.guard import CallLimitReached, CallNotAllowed, TimeLimitReached

SENSITIVE_TAG_KEYS = re.compile(r"^(env|environment|stage|tier)$", re.IGNORECASE)
SENSITIVE_TAG_VALUES = re.compile(r"^(prod|production|live)$", re.IGNORECASE)
SENSITIVE_WORDS = re.compile(r"confidential|sensitive|restricted|secret|pii|phi|pci|customer[-_ ]?data", re.IGNORECASE)
ADMINISTRATOR_ACCESS = "arn:aws:iam::aws:policy/AdministratorAccess"
# Stands in for a resource policy that couldn't be read: it may let anyone in, and may deny anyone.
UNREAD_POLICY = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*"}, {"Effect": "Deny", "Principal": "*", "Action": "*"}],
                 "Unread": True}


def is_sensitive(tags: dict[str, str]) -> bool:
    """Tagged as production or confidential. No tag means we don't know, which counts as not sensitive here."""
    return any((SENSITIVE_TAG_KEYS.match(key) and SENSITIVE_TAG_VALUES.match(value))
               or SENSITIVE_WORDS.search(key) or SENSITIVE_WORDS.search(value) for key, value in tags.items())


def tag_dict(tag_list) -> dict[str, str]:
    return {str(tag.get("Key", "")): str(tag.get("Value", "")) for tag in tag_list or [] if isinstance(tag, dict)}


def document_of(raw) -> dict | None:
    """A policy document as a dict whose Statement is a list. AWS may URL-encode it, and allows one statement alone."""
    try:
        document = json.loads(unquote(raw)) if isinstance(raw, str) else raw
    except ValueError:
        return None
    if not isinstance(document, dict):
        return None
    statements = document.get("Statement")
    return {**document, "Statement": [statements] if isinstance(statements, dict) else statements or []}


@dataclass
class Policy:
    label: str  # "inline policy 'x'" or "managed policy 'x'"
    document: dict | None  # None if it couldn't be read: it could be the one that grants everything
    arn: str = ""  # managed policies only
    is_customer_managed: bool = False


@dataclass
class Principal:
    arn: str
    kind: str  # user, role or group
    name: str
    policies: list[Policy] = field(default_factory=list)  # its own, then its groups'
    groups: list[str] = field(default_factory=list)  # group ARNs
    has_boundary: bool = False
    trust: dict | None = None  # roles only


@dataclass
class Bucket:
    name: str
    tags: dict[str, str] = field(default_factory=dict)
    policy: dict | None = None


@dataclass
class Secret:
    arn: str
    name: str
    region: str
    kms_key: str = ""  # its own key, empty for the AWS-managed one
    policy: dict | None = None


@dataclass
class Database:
    arn: str
    name: str
    region: str
    is_cluster: bool
    resource_id: str = ""
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class Account:
    account_id: str
    users: dict[str, Principal] = field(default_factory=dict)  # by ARN
    roles: dict[str, Principal] = field(default_factory=dict)
    groups: dict[str, Principal] = field(default_factory=dict)
    buckets: list[Bucket] = field(default_factory=list)
    secrets: list[Secret] = field(default_factory=list)
    databases: list[Database] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)  # {"call", "region", "code"}
    unread: set[str] = field(default_factory=set)  # parts that couldn't be read: iam, s3, secretsmanager, rds

    def user_named(self, user_name: str) -> Principal | None:
        return next((user for user in self.users.values() if user.name == user_name), None)

    def role_named(self, role_name: str) -> Principal | None:
        return next((role for role in self.roles.values() if role.name == role_name), None)


def error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "Unknown"))[:100]
    if isinstance(error, CallNotAllowed):
        return "NotOnTheCallList"
    return type(error).__name__


class Collector:
    def __init__(self, clients: Callable, account_id: str):
        self.clients = clients  # clients(service, region=None)
        self.account = Account(account_id)

    def attempt(self, part: str, call: str, region: str | None, ask: Callable):
        """The answer, or None after recording why. The call and time limits are passed on, so the run can stop."""
        try:
            return ask()
        except (CallLimitReached, TimeLimitReached):
            raise
        except (ClientError, BotoCoreError, CallNotAllowed) as error:
            # CallNotAllowed: botocore wanted a call that isn't on the list, such as HeadBucket to find a bucket's region.
            self.account.errors.append({"call": call, **({"region": region} if region else {}), "code": error_code(error)})
            self.account.unread.add(part)
            return None

    def collect(self) -> Account:
        self.collect_iam()
        self.collect_buckets()
        regions = self.attempt("regions", "ec2:DescribeRegions", None, lambda: [
            region["RegionName"] for region in self.clients("ec2").describe_regions()["Regions"]])
        if regions is None:
            self.account.unread |= {"secretsmanager", "rds"}
            regions = []
        for region in regions:
            self.collect_secrets(region)
            self.collect_databases(region)
        return self.account

    # ---------- IAM ----------

    def collect_iam(self) -> None:
        def every_page():
            pages = self.clients("iam").get_paginator("get_account_authorization_details").paginate()
            return list(pages)

        pages = self.attempt("iam", "iam:GetAccountAuthorizationDetails", None, every_page)
        if pages is None:
            return
        managed: dict[str, Policy] = {}
        for page in pages:
            for policy in page.get("Policies", []):
                default = next((version for version in policy.get("PolicyVersionList", []) if version.get("IsDefaultVersion")), None)
                managed[policy["Arn"]] = Policy(f"managed policy '{policy.get('PolicyName', '')}'",
                                                document_of(default.get("Document")) if default else None,
                                                policy["Arn"], is_customer_managed=":iam::aws:policy/" not in policy["Arn"])

        def attached(entry) -> list[Policy]:
            found = []
            for attachment in entry.get("AttachedManagedPolicies", []):
                arn = attachment.get("PolicyArn", "")
                if arn in managed:
                    found.append(managed[arn])
                elif arn == ADMINISTRATOR_ACCESS:
                    found.append(Policy("managed policy 'AdministratorAccess'",
                                        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, arn))
                else:
                    # An AWS managed policy. Its document isn't in the details unless it's in use and asked for, so
                    # what it allows comes from the simulator only.
                    found.append(Policy(f"managed policy '{attachment.get('PolicyName', '')}'", None, arn))
            return found

        def inline(entries, name_key="PolicyName") -> list[Policy]:
            return [Policy(f"inline policy '{entry.get(name_key, '')}'", document_of(entry.get("PolicyDocument")))
                    for entry in entries or []]

        for page in pages:
            for group in page.get("GroupDetailList", []):
                self.account.groups[group["Arn"]] = Principal(
                    group["Arn"], "group", group.get("GroupName", ""),
                    inline(group.get("GroupPolicyList")) + attached(group))
        for page in pages:
            for user in page.get("UserDetailList", []):
                group_arns = [arn for arn, group in self.account.groups.items() if group.name in user.get("GroupList", [])]
                policies = inline(user.get("UserPolicyList")) + attached(user)
                for group_arn in group_arns:
                    group = self.account.groups[group_arn]
                    policies += [Policy(f"{policy.label} of group '{group.name}'", policy.document, policy.arn,
                                        policy.is_customer_managed) for policy in group.policies]
                self.account.users[user["Arn"]] = Principal(
                    user["Arn"], "user", user.get("UserName", ""), policies, group_arns,
                    has_boundary=bool(user.get("PermissionsBoundary")))
            for role in page.get("RoleDetailList", []):
                self.account.roles[role["Arn"]] = Principal(
                    role["Arn"], "role", role.get("RoleName", ""), inline(role.get("RolePolicyList")) + attached(role),
                    has_boundary=bool(role.get("PermissionsBoundary")), trust=document_of(role.get("AssumeRolePolicyDocument")))

    # ---------- data ----------

    def collect_buckets(self) -> None:
        listed = self.attempt("s3", "s3:ListAllMyBuckets", None, lambda: self.clients("s3").list_buckets().get("Buckets", []))
        for entry in listed or []:
            bucket = Bucket(entry["Name"])
            # ListBuckets names each bucket's region. Asking in the right one avoids a redirect, which can need HeadBucket.
            region = entry.get("BucketRegion") or None
            bucket.tags = self.optional("s3", "s3:GetBucketTagging", region, "NoSuchTagSet", lambda name=bucket.name, region=region: tag_dict(
                self.clients("s3", region).get_bucket_tagging(Bucket=name).get("TagSet")), {})
            bucket.policy = self.optional("s3", "s3:GetBucketPolicy", region, "NoSuchBucketPolicy", lambda name=bucket.name, region=region: document_of(
                self.clients("s3", region).get_bucket_policy(Bucket=name).get("Policy")), None, UNREAD_POLICY)
            self.account.buckets.append(bucket)

    def optional(self, part: str, call: str, region: str | None, absent_code: str, ask: Callable, absent_value, unread_value=None):
        """A setting that may not exist, such as a bucket policy. Not existing isn't an error. Not being able to read it
        is, and gives unread_value."""
        try:
            return ask()
        except (CallLimitReached, TimeLimitReached):
            raise
        except (ClientError, BotoCoreError, CallNotAllowed) as error:
            if isinstance(error, ClientError) and error_code(error) in (absent_code, "ResourceNotFoundException"):
                return absent_value
            self.account.errors.append({"call": call, **({"region": region} if region else {}), "code": error_code(error)})
            self.account.unread.add(part)
            return absent_value if unread_value is None else unread_value

    def collect_secrets(self, region: str) -> None:
        def every_secret():
            pages = self.clients("secretsmanager", region).get_paginator("list_secrets").paginate()
            return [secret for page in pages for secret in page.get("SecretList", [])]

        for entry in self.attempt("secretsmanager", "secretsmanager:ListSecrets", region, every_secret) or []:
            secret = Secret(entry["ARN"], entry.get("Name", ""), region, kms_key=str(entry.get("KmsKeyId") or ""))
            secret.policy = self.optional("secretsmanager", "secretsmanager:GetResourcePolicy", region, "ResourceNotFoundException",
                                          lambda arn=secret.arn: document_of(self.clients("secretsmanager", region)
                                                                             .get_resource_policy(SecretId=arn).get("ResourcePolicy")), None,
                                          UNREAD_POLICY)
            self.account.secrets.append(secret)

    def collect_databases(self, region: str) -> None:
        instances = self.attempt("rds", "rds:DescribeDBInstances", region, lambda: [
            entry for page in self.clients("rds", region).get_paginator("describe_db_instances").paginate()
            for entry in page.get("DBInstances", [])])
        for entry in instances or []:
            if entry.get("DBClusterIdentifier"):
                continue  # part of a cluster, which is checked as one
            self.account.databases.append(Database(entry["DBInstanceArn"], entry.get("DBInstanceIdentifier", ""), region, False,
                                                   entry.get("DbiResourceId", ""), tag_dict(entry.get("TagList"))))
        clusters = self.attempt("rds", "rds:DescribeDBClusters", region, lambda: [
            entry for page in self.clients("rds", region).get_paginator("describe_db_clusters").paginate()
            for entry in page.get("DBClusters", [])])
        for entry in clusters or []:
            self.account.databases.append(Database(entry["DBClusterArn"], entry.get("DBClusterIdentifier", ""), region, True,
                                                   entry.get("DbClusterResourceId", ""), tag_dict(entry.get("TagList"))))
