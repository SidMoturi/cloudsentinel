"""What an identity can do: administrator, data it can read or destroy, and ways to gain more access.

AWS is mocked: moto holds the account, and FakeSimulator answers like AWS's simulator from the account's own policies,
because moto doesn't have one. Each way to gain access has a test where it's there and one where it isn't.
"""

from __future__ import annotations

import json
import socket

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber
from moto import mock_aws

from cloudsentinel.reach.account import Collector, Policy
from cloudsentinel.reach.guard import CALL_LIST, CallGuard, CallNotAllowed, guarded_session
from cloudsentinel.reach.permissions import CANNOT_TELL, NO, YES, check_principal, find_principal
from cloudsentinel.reach.simulator import AwsSimulator, evaluations_of
from tests.reach_fakes import FakeSimulator

ACCOUNT = "123456789012"  # moto's
REGION = "us-east-1"
EVERYTHING = {"Effect": "Allow", "Action": "*", "Resource": "*"}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("a test tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def aws():
    with mock_aws():
        yield lambda service, region=None: boto3.client(service, region_name=region or REGION,
                                                        aws_access_key_id="AKIASETUPKEYSEXAMPLE", aws_secret_access_key="fake")


def document(*statement_list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statement_list)})


def allow(actions, resources="*", **extra) -> dict:
    return {"Effect": "Allow", "Action": actions, "Resource": resources, **extra}


def trust(*principals, service=None) -> str:
    named = {"Service": service} if service else {"AWS": list(principals)}
    return document({"Effect": "Allow", "Principal": named, "Action": "sts:AssumeRole"})


def make_user(clients, name, *statement_list):
    clients("iam").create_user(UserName=name)
    if statement_list:
        clients("iam").put_user_policy(UserName=name, PolicyName=f"{name}-policy", PolicyDocument=document(*statement_list))
    return f"arn:aws:iam::{ACCOUNT}:user/{name}"


def make_role(clients, name, trust_document, *statement_list, path="/"):
    clients("iam").create_role(RoleName=name, Path=path, AssumeRolePolicyDocument=trust_document)
    if statement_list:
        clients("iam").put_role_policy(RoleName=name, PolicyName=f"{name}-policy", PolicyDocument=document(*statement_list))
    return f"arn:aws:iam::{ACCOUNT}:role{path}{name}"


def checked(clients, arn: str) -> dict:
    account = Collector(clients, ACCOUNT).collect()
    principal = account.users.get(arn) or account.roles.get(arn)
    return check_principal(principal, account, FakeSimulator(account))


def path_answers(result: dict, path: str) -> list[dict]:
    return [entry for entry in result["escalation"] if entry["path"] == path]


def answer_for(result: dict, path: str) -> str:
    entries = path_answers(result, path)
    return YES if any(entry["answer"] == YES for entry in entries) else (
        CANNOT_TELL if any(entry["answer"] == CANNOT_TELL for entry in entries) else NO)


def access(result: dict, service: str, action: str) -> dict:
    return next(entry for entry in result["access"] if (entry["service"], entry["action"]) == (service, action))


# ---------- administrator ----------

def test_an_identity_allowed_everything_is_an_administrator(aws):
    result = checked(aws, make_user(aws, "example-bot", EVERYTHING))
    assert result["is_admin"] == YES and result["escalation"] == [] and result["complete"]


def test_an_identity_allowed_one_service_is_not(aws):
    result = checked(aws, make_user(aws, "example-bot", allow("s3:*")))
    assert result["is_admin"] == NO


def test_an_administrator_behind_a_condition_is_cannot_tell(aws):
    result = checked(aws, make_user(aws, "example-bot", allow("*", Condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}})))
    assert result["is_admin"] == CANNOT_TELL and not result["complete"]
    assert any(entry["code"] == "missing_condition_value" for entry in result["unknown"])


# ---------- data ----------

def test_buckets_counts_names_and_sensitive_tags(aws):
    for name in ("example-reports", "example-logs", "example-public"):
        aws("s3").create_bucket(Bucket=name)
    aws("s3").put_bucket_tagging(Bucket="example-reports", Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]})
    result = checked(aws, make_user(aws, "example-bot", allow("s3:GetObject", ["arn:aws:s3:::example-reports/*", "arn:aws:s3:::example-logs/*"])))
    read = access(result, "s3", "read")
    assert (read["answer"], read["count"], read["total"], read["sensitive"]) == (YES, 2, 3, 1)
    assert sorted(read["resources"]) == ["example-logs", "example-reports"]
    assert access(result, "s3", "destroy")["answer"] == NO


def test_a_policy_for_part_of_a_bucket_is_not_missed(aws):
    """Only reports/*: asking about a made-up name at the top would come back "no"."""
    aws("s3").create_bucket(Bucket="example-reports")
    result = checked(aws, make_user(aws, "example-bot", allow("s3:GetObject", "arn:aws:s3:::example-reports/reports/2026/*")))
    assert access(result, "s3", "read")["answer"] == YES


def test_a_permission_for_a_name_we_did_not_guess_is_cannot_tell(aws):
    """A pattern in the middle of the path, which the probe names don't reproduce."""
    aws("s3").create_bucket(Bucket="example-reports")
    result = checked(aws, make_user(aws, "example-bot", allow("s3:GetObject", "arn:aws:s3:::example-reports/team-?/data.csv")))
    read = access(result, "s3", "read")
    assert read["answer"] == CANNOT_TELL and not result["complete"]
    assert any(entry["code"] == "narrower_permission" for entry in result["unknown"])


def test_a_permission_on_another_bucket_does_not_make_this_one_unsure(aws):
    aws("s3").create_bucket(Bucket="example-reports")
    result = checked(aws, make_user(aws, "example-bot", allow("s3:GetObject", "arn:aws:s3:::example-elsewhere/*")))
    assert access(result, "s3", "read")["answer"] == NO


def test_a_bucket_policy_that_lets_the_identity_in_is_never_no(aws):
    aws("s3").create_bucket(Bucket="example-shared")
    bot = make_user(aws, "example-bot")
    aws("s3").put_bucket_policy(Bucket="example-shared", Policy=document(
        {"Effect": "Allow", "Principal": {"AWS": bot}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-shared/*"}))
    result = checked(aws, bot)
    assert access(result, "s3", "read")["answer"] == CANNOT_TELL
    assert any(entry["code"] == "resource_policy" for entry in result["unknown"])


def test_deleting_a_bucket_counts_as_destroying_it(aws):
    aws("s3").create_bucket(Bucket="example-logs")
    result = checked(aws, make_user(aws, "example-bot", allow("s3:DeleteBucket", "arn:aws:s3:::example-*")))
    assert (access(result, "s3", "destroy")["answer"], access(result, "s3", "read")["answer"]) == (YES, NO)


def test_secrets_need_their_own_kms_key_too(aws):
    secrets = aws("secretsmanager")
    plain = secrets.create_secret(Name="example/plain", SecretString="fake")["ARN"]
    own_key = aws("kms").create_key()["KeyMetadata"]["Arn"]
    secrets.create_secret(Name="example/own-key", SecretString="fake", KmsKeyId=own_key)
    result = checked(aws, make_user(aws, "example-bot", allow("secretsmanager:GetSecretValue", plain.rsplit("-", 1)[0] + "-*"),
                                    allow("secretsmanager:GetSecretValue", f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:example/own-key-*")))
    read = access(result, "secretsmanager", "read")
    assert (read["answer"], read["count"], read["sensitive"]) == (YES, 1, 1)  # every secret counts as sensitive
    assert any(entry["code"] == "resource_policy" and "KMS" in entry["detail"] for entry in result["unknown"])


def test_secrets_with_their_key_allowed_are_yes(aws):
    own_key = aws("kms").create_key()["KeyMetadata"]["Arn"]
    aws("secretsmanager").create_secret(Name="example/own-key", SecretString="fake", KmsKeyId=own_key)
    result = checked(aws, make_user(aws, "example-bot", allow(["secretsmanager:GetSecretValue", "kms:Decrypt"])))
    assert access(result, "secretsmanager", "read")["count"] == 1 and result["complete"]


def test_databases_read_by_password_reset_and_destroyed_by_delete(aws):
    aws("rds").create_db_instance(DBInstanceIdentifier="example-db", DBInstanceClass="db.t3.micro", Engine="postgres",
                                  MasterUsername="example", MasterUserPassword="fake-password", AllocatedStorage=20,
                                  Tags=[{"Key": "environment", "Value": "production"}])
    result = checked(aws, make_user(aws, "example-bot", allow(["rds:ModifyDBInstance", "rds:DeleteDBInstance"])))
    read, destroy = access(result, "rds", "read"), access(result, "rds", "destroy")
    assert (read["answer"], read["sensitive"], destroy["answer"]) == (YES, 1, YES)


def test_a_database_user_permission_counts_as_reading(aws):
    instance = aws("rds").create_db_instance(DBInstanceIdentifier="example-db", DBInstanceClass="db.t3.micro", Engine="postgres",
                                             MasterUsername="example", MasterUserPassword="fake-password", AllocatedStorage=20)
    resource_id = instance["DBInstance"]["DbiResourceId"]
    result = checked(aws, make_user(aws, "example-bot", allow("rds-db:connect", f"arn:aws:rds-db:{REGION}:{ACCOUNT}:dbuser:{resource_id}/app")))
    assert access(result, "rds", "read")["answer"] == CANNOT_TELL  # allowed as "app", and we asked about a made-up user


def test_an_identity_with_no_data_access_is_no_everywhere(aws):
    aws("s3").create_bucket(Bucket="example-logs")
    aws("secretsmanager").create_secret(Name="example/plain", SecretString="fake")
    result = checked(aws, make_user(aws, "example-bot", allow("ec2:DescribeInstances")))
    assert {entry["answer"] for entry in result["access"]} == {NO}
    assert {entry["answer"] for entry in result["escalation"]} == {NO}
    assert result["complete"]


# ---------- ways to gain more access, each there and not there ----------

@pytest.fixture
def admins(aws):
    """A stronger user, a stronger group, and stronger roles trusted by the account and by Lambda."""
    make_user(aws, "example-admin", EVERYTHING)
    aws("iam").create_group(GroupName="example-admins")
    aws("iam").put_group_policy(GroupName="example-admins", PolicyName="everything", PolicyDocument=document(EVERYTHING))
    make_role(aws, "example-account-admin", trust(f"arn:aws:iam::{ACCOUNT}:root"), EVERYTHING)
    make_role(aws, "example-lambda-admin", trust(service="lambda.amazonaws.com"), EVERYTHING)
    make_user(aws, "example-other")
    return aws


ADMIN_USER = f"arn:aws:iam::{ACCOUNT}:user/example-admin"
ADMIN_ROLE = f"arn:aws:iam::{ACCOUNT}:role/example-account-admin"
LAMBDA_ROLE = f"arn:aws:iam::{ACCOUNT}:role/example-lambda-admin"
OTHER_USER = f"arn:aws:iam::{ACCOUNT}:user/example-other"


@pytest.mark.parametrize(("path", "risky", "safe"), [
    ("create_access_key", allow("iam:CreateAccessKey", ADMIN_USER), allow("iam:CreateAccessKey", OTHER_USER)),
    ("set_login_password", allow("iam:UpdateLoginProfile", "*"), allow("iam:GetLoginProfile", "*")),
    ("grant_own_policy", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCOUNT}:user/example-bot"), allow("iam:PutUserPolicy", OTHER_USER)),
    ("grant_own_policy", allow("iam:AddUserToGroup", f"arn:aws:iam::{ACCOUNT}:group/example-admins"), allow("iam:ListGroups")),
    ("open_role_trust", allow("iam:UpdateAssumeRolePolicy", ADMIN_ROLE), allow("iam:GetRole", ADMIN_ROLE)),
    ("assume_role", allow("sts:AssumeRole", ADMIN_ROLE), allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT}:role/example-missing")),
    ("pass_role_to_compute", allow(["iam:PassRole", "lambda:CreateFunction"], "*"), allow("iam:PassRole", LAMBDA_ROLE)),
])
def test_each_way_to_gain_access(admins, path, risky, safe):
    risky_result = checked(admins, make_user(admins, "example-bot", risky))
    assert answer_for(risky_result, path) == YES, risky_result["escalation"]
    admins("iam").delete_user_policy(UserName="example-bot", PolicyName="example-bot-policy")
    admins("iam").put_user_policy(UserName="example-bot", PolicyName="example-bot-policy", PolicyDocument=document(safe))
    safe_result = checked(admins, f"arn:aws:iam::{ACCOUNT}:user/example-bot")
    assert answer_for(safe_result, path) == NO, safe_result["escalation"]


def test_a_found_way_names_its_target_and_what_it_needs(admins):
    result = checked(admins, make_user(admins, "example-bot", allow("iam:CreateAccessKey", ADMIN_USER)))
    assert path_answers(result, "create_access_key") == [{"path": "create_access_key", "answer": YES, "target": ADMIN_USER,
                                                          "target_is_admin": True, "needs": ["iam:CreateAccessKey"]}]


def test_editing_its_own_managed_policy(aws):
    policy_arn = aws("iam").create_policy(PolicyName="example-bot-managed", PolicyDocument=document(allow("s3:ListBucket")))["Policy"]["Arn"]
    make_user(aws, "example-bot", allow("iam:CreatePolicyVersion", policy_arn))
    aws("iam").attach_user_policy(UserName="example-bot", PolicyArn=policy_arn)
    assert answer_for(checked(aws, f"arn:aws:iam::{ACCOUNT}:user/example-bot"), "edit_own_policy") == YES
    aws("iam").delete_user_policy(UserName="example-bot", PolicyName="example-bot-policy")
    aws("iam").put_user_policy(UserName="example-bot", PolicyName="example-bot-policy",
                               PolicyDocument=document(allow("iam:CreatePolicyVersion", f"arn:aws:iam::{ACCOUNT}:policy/someone-else")))
    assert answer_for(checked(aws, f"arn:aws:iam::{ACCOUNT}:user/example-bot"), "edit_own_policy") == NO


def test_a_role_that_trusts_the_identity_by_name_needs_nothing_else(aws):
    bot = make_user(aws, "example-bot")
    make_role(aws, "example-trusting-admin", trust(bot), EVERYTHING)
    assert answer_for(checked(aws, bot), "assume_role") == YES


def test_a_role_that_trusts_someone_else_is_no(aws):
    bot = make_user(aws, "example-bot", allow("sts:AssumeRole"))
    make_role(aws, "example-other-admin", trust(f"arn:aws:iam::{ACCOUNT}:user/example-other"), EVERYTHING)
    assert answer_for(checked(aws, bot), "assume_role") == NO


def test_passing_a_role_needs_all_three_parts(admins):
    """Allowed to pass the role, allowed to start compute, and the role trusts that compute."""
    with_ec2 = checked(admins, make_user(admins, "example-bot", allow(["iam:PassRole", "ec2:RunInstances"])))
    assert answer_for(with_ec2, "pass_role_to_compute") == NO  # the admin role trusts Lambda, not EC2
    admins("iam").put_user_policy(UserName="example-bot", PolicyName="example-bot-policy",
                                  PolicyDocument=document(allow("lambda:CreateFunction")))
    assert answer_for(checked(admins, f"arn:aws:iam::{ACCOUNT}:user/example-bot"), "pass_role_to_compute") == NO
    admins("iam").put_user_policy(UserName="example-bot", PolicyName="example-bot-policy",
                                  PolicyDocument=document(allow(["iam:PassRole", "lambda:CreateFunction"])))
    found = path_answers(checked(admins, f"arn:aws:iam::{ACCOUNT}:user/example-bot"), "pass_role_to_compute")
    assert [(entry["answer"], entry["target"]) for entry in found] == [(YES, LAMBDA_ROLE)]


def test_changing_function_code_is_cannot_tell_when_an_admin_function_could_exist(admins):
    result = checked(admins, make_user(admins, "example-bot", allow("lambda:UpdateFunctionCode")))
    assert answer_for(result, "update_function_code") == CANNOT_TELL and not result["complete"]
    admins("iam").put_user_policy(UserName="example-bot", PolicyName="example-bot-policy",
                                  PolicyDocument=document(allow("lambda:GetFunction")))
    assert answer_for(checked(admins, f"arn:aws:iam::{ACCOUNT}:user/example-bot"), "update_function_code") == NO


def test_a_way_behind_a_condition_is_cannot_tell(admins):
    result = checked(admins, make_user(admins, "example-bot", allow("iam:CreateAccessKey", ADMIN_USER,
                                                                    Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})))
    assert answer_for(result, "create_access_key") == CANNOT_TELL


def test_an_explicit_deny_wins(admins):
    result = checked(admins, make_user(admins, "example-bot", allow("iam:CreateAccessKey"),
                                       {"Effect": "Deny", "Action": "iam:CreateAccessKey", "Resource": ADMIN_USER}))
    assert answer_for(result, "create_access_key") == NO


# ---------- matching identities to IAM ----------

def test_users_keep_their_path(aws):
    aws("iam").create_user(UserName="example-bot", Path="/bots/")
    account = Collector(aws, ACCOUNT).collect()
    assert find_principal(account, "access_key_id", user_name="example-bot").arn == f"arn:aws:iam::{ACCOUNT}:user/bots/example-bot"


def test_sso_roles_are_matched_by_their_permission_set_name(aws):
    sso_role = make_role(aws, "AWSReservedSSO_ExampleDeveloper_0123456789abcdef", trust(f"arn:aws:iam::{ACCOUNT}:root"),
                         path="/aws-reserved/sso.amazonaws.com/")
    make_role(aws, "AWSReservedSSO_ExampleDeveloperAdmin_0123456789abcdef", trust(f"arn:aws:iam::{ACCOUNT}:root"),
              path="/aws-reserved/sso.amazonaws.com/")
    account = Collector(aws, ACCOUNT).collect()
    assert find_principal(account, "sso_role", role_name="ExampleDeveloper").arn == sso_role
    assert find_principal(account, "sso_role", role_name="ExampleViewer") is None


def test_logins_and_roles_are_matched(aws):
    bot = make_user(aws, "example-bot")
    role = make_role(aws, "example-deploy", trust(f"arn:aws:iam::{ACCOUNT}:root"))
    account = Collector(aws, ACCOUNT).collect()
    assert find_principal(account, "login_session", f"arn:aws:iam::{ACCOUNT}:user/example-bot").arn == bot
    assert find_principal(account, "login_session", f"arn:aws:sts::{ACCOUNT}:assumed-role/example-deploy/someone").arn == role
    assert find_principal(account, "role_arn", role).arn == role


def test_a_role_says_its_session_may_be_narrower(aws):
    role = make_role(aws, "example-deploy", trust(f"arn:aws:iam::{ACCOUNT}:root"), allow("s3:ListBucket"))
    result = checked(aws, role)
    assert {"code": "session_may_be_narrower", "detail": "a session can carry extra limits, so this is the most it can do"} in result["unknown"]
    assert result["complete"]  # the most it can do is still a complete answer


# ---------- denied and failed calls ----------

def test_a_denied_list_is_cannot_tell_never_no(aws):
    aws("secretsmanager").create_secret(Name="example/plain", SecretString="fake")

    def denying(service, region=None):
        if service == "secretsmanager":
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "ListSecrets")
        return aws(service, region)

    bot = make_user(aws, "example-bot", allow("secretsmanager:GetSecretValue"))
    account = Collector(denying, ACCOUNT).collect()
    result = check_principal(account.users[bot], account, FakeSimulator(account))
    assert access(result, "secretsmanager", "read")["answer"] == CANNOT_TELL and not result["complete"]
    assert {"call": "secretsmanager:ListSecrets", "region": REGION, "code": "AccessDeniedException"} in account.errors


def test_unreadable_iam_means_no_stronger_identities_are_known(aws):
    def denying(service, region=None):
        if service == "iam":
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetAccountAuthorizationDetails")
        return aws(service, region)

    account = Collector(denying, ACCOUNT).collect()
    assert "iam" in account.unread and not account.users


def test_an_aws_managed_policy_without_its_document_makes_a_no_unsure(aws):
    """Its text isn't in the account's details, so it may allow a name we didn't guess."""
    aws("s3").create_bucket(Bucket="example-logs")
    bot = make_user(aws, "example-bot")
    account = Collector(aws, ACCOUNT).collect()
    account.users[bot].policies.append(Policy("managed policy 'ReadOnlyAccess'", None, "arn:aws:iam::aws:policy/ReadOnlyAccess"))
    result = check_principal(account.users[bot], account, FakeSimulator(account))
    assert access(result, "s3", "read")["answer"] == CANNOT_TELL


# ---------- the real simulator client ----------

def test_the_simulator_client_reads_answers_in_batches():
    """Stubber answers before the guard's hook runs, so this uses a plain client. The guard is tested in test_reach."""
    iam = boto3.client("iam", region_name=REGION, aws_access_key_id="AKIAAUDITKEYSEXAMPLE", aws_secret_access_key="fake")
    resources = [f"arn:aws:s3:::example-{number}/x" for number in range(30)]
    with Stubber(iam) as stubber:
        for batch in (resources[:25], resources[25:]):
            # The layout AWS really answers in, copied from a live reply on 2026-12-20.
            stubber.add_response("simulate_principal_policy", {"IsTruncated": False, "EvaluationResults": [
                {"EvalActionName": "s3:GetObject", "EvalResourceName": "arn:aws:s3:::${BucketName}/${KeyName}",
                 "EvalDecision": "implicitDeny", "MissingContextValues": [], "MatchedStatements": [],
                 "ResourceSpecificResults": [
                     {"EvalResourceName": resource, "EvalResourceDecision": "allowed",
                      "MissingContextValues": ["aws:SourceIp"] if resource.endswith("-0/x") else [],
                      "MatchedStatements": [{"SourcePolicyId": "example-policy", "SourcePolicyType": "IAM Policy"}]}
                     for resource in batch]}]}, {"PolicySourceArn": f"arn:aws:iam::{ACCOUNT}:user/example-bot",
                                          "ActionNames": ["s3:GetObject"], "ResourceArns": batch})
        evaluations = AwsSimulator(iam).ask(f"arn:aws:iam::{ACCOUNT}:user/example-bot", ["s3:GetObject"], resources)
        stubber.assert_no_pending_responses()  # 30 names in two batches of at most 25
    assert len(evaluations) == 30 and evaluations[0].missing_context == ("aws:SourceIp",) and not evaluations[0].is_clear_yes
    assert evaluations[1].is_clear_yes and evaluations[1].matched == ("inline policy 'example-policy'",)


def test_each_resource_gets_its_own_decision():
    result = {"EvalActionName": "s3:DeleteObject", "EvalResourceName": "arn:aws:s3:::${BucketName}/${KeyName}",
              "EvalDecision": "allowed", "ResourceSpecificResults": [
                  {"EvalResourceName": "arn:aws:s3:::example-a/x", "EvalResourceDecision": "allowed"},
                  {"EvalResourceName": "arn:aws:s3:::example-b/x", "EvalResourceDecision": "explicitDeny"}]}
    asked = ["arn:aws:s3:::example-a/x", "arn:aws:s3:::example-b/x"]
    assert [(found.resource, found.decision) for found in evaluations_of(result, asked)] == [
        (asked[0], "allowed"), (asked[1], "explicitDeny")]


def test_an_answer_without_a_list_belongs_to_the_one_resource_asked_about():
    result = {"EvalActionName": "iam:CreateUser", "EvalResourceName": "arn:aws:iam::${Account}:user/${UserName}",
              "EvalDecision": "allowed", "MissingContextValues": ["aws:SourceIp"]}
    [only] = evaluations_of(result, ["*"])
    assert only.resource == "*" and only.missing_context == ("aws:SourceIp",)
    # With several resources and no list, it can't be matched to any of them, which reads as "can't tell".
    assert evaluations_of(result, ["first", "second"])[0].resource not in ("first", "second")


def test_the_simulator_cannot_be_used_to_do_anything(tmp_path):
    (tmp_path / "config").write_text("[profile security-audit]\nregion = us-east-1\n")
    (tmp_path / "credentials").write_text("[security-audit]\naws_access_key_id = AKIAAUDITKEYSEXAMPLE\naws_secret_access_key = fake\n")
    guard = CallGuard(frozenset(CALL_LIST), max_calls=10, deadline=float("inf"))
    session = guarded_session("security-audit", REGION, guard, str(tmp_path / "config"), str(tmp_path / "credentials"))
    with pytest.raises(CallNotAllowed):
        session.client("iam").simulate_custom_policy(PolicyInputList=["{}"], ActionNames=["s3:GetObject"])
    with pytest.raises(CallNotAllowed):
        session.client("lambda", region_name=REGION).list_functions()


# ---------- resource and trust policies, read carefully ----------

def bucket_with_policy(clients, *statement_list):
    clients("s3").create_bucket(Bucket="example-shared")
    clients("s3").put_bucket_policy(Bucket="example-shared", Policy=document(*statement_list))


def test_a_deny_without_tls_rule_does_not_make_reading_unsure(aws):
    bot = make_user(aws, "example-bot", allow("s3:GetObject"))
    bucket_with_policy(aws, {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::example-shared/*",
                             "Condition": {"Bool": {"aws:SecureTransport": "false"}}})
    assert access(checked(aws, bot), "s3", "read")["answer"] == YES


def test_a_deny_that_may_apply_makes_reading_unsure(aws):
    bot = make_user(aws, "example-bot", allow("s3:GetObject"))
    bucket_with_policy(aws, {"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-shared/*",
                             "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-example"}}})
    assert access(checked(aws, bot), "s3", "read")["answer"] == CANNOT_TELL


def test_a_bucket_policy_naming_the_account_leaves_it_to_iam(aws):
    bot = make_user(aws, "example-bot")
    bucket_with_policy(aws, {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "s3:GetObject",
                             "Resource": "arn:aws:s3:::example-shared/*"})
    assert access(checked(aws, bot), "s3", "read")["answer"] == NO


def test_a_bucket_policy_for_another_action_does_not_count(aws):
    bot = make_user(aws, "example-bot")
    bucket_with_policy(aws, {"Effect": "Allow", "Principal": {"AWS": bot}, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::example-shared/*"})
    assert access(checked(aws, bot), "s3", "read")["answer"] == NO


def conditional_trust(*statement_list) -> str:
    return document(*statement_list)


def test_a_trust_deny_with_a_condition_is_not_a_certain_no(aws):
    bot = make_user(aws, "example-bot")
    make_role(aws, "example-trusting-admin", conditional_trust(
        {"Effect": "Allow", "Principal": {"AWS": bot}, "Action": "sts:AssumeRole"},
        {"Effect": "Deny", "Principal": {"AWS": bot}, "Action": "sts:AssumeRole", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}},
    ), EVERYTHING)
    assert answer_for(checked(aws, bot), "assume_role") == CANNOT_TELL


def test_a_trust_deny_with_a_condition_and_no_allow_is_no(aws):
    bot = make_user(aws, "example-bot", allow("sts:AssumeRole"))
    make_role(aws, "example-closed-admin", conditional_trust(
        {"Effect": "Deny", "Principal": {"AWS": bot}, "Action": "sts:AssumeRole", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}},
    ), EVERYTHING)
    assert answer_for(checked(aws, bot), "assume_role") == NO


def test_an_unconditional_trust_deny_wins(aws):
    bot = make_user(aws, "example-bot", allow("sts:AssumeRole"))
    make_role(aws, "example-closed-admin", conditional_trust(
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"},
        {"Effect": "Deny", "Principal": {"AWS": bot}, "Action": "sts:AssumeRole"},
    ), EVERYTHING)
    assert answer_for(checked(aws, bot), "assume_role") == NO


def test_a_target_with_a_permission_boundary_is_never_a_certain_yes(aws):
    make_user(aws, "example-bounded-admin", EVERYTHING)
    bot = make_user(aws, "example-bot", allow("iam:CreateAccessKey"))
    account = Collector(aws, ACCOUNT).collect()
    account.user_named("example-bounded-admin").has_boundary = True  # moto doesn't keep boundaries
    result = check_principal(account.users[bot], account, FakeSimulator(account))
    assert answer_for(result, "create_access_key") == CANNOT_TELL
    account.user_named("example-bounded-admin").has_boundary = False
    assert answer_for(check_principal(account.users[bot], account, FakeSimulator(account)), "create_access_key") == YES


def test_aws_default_key_for_secrets_needs_no_kms_check(aws):
    aws("secretsmanager").create_secret(Name="example/default-key", SecretString="fake", KmsKeyId="alias/aws/secretsmanager")
    result = checked(aws, make_user(aws, "example-bot", allow("secretsmanager:GetSecretValue")))
    assert access(result, "secretsmanager", "read")["answer"] == YES and result["complete"]


def test_a_call_botocore_wanted_that_is_not_on_the_list_is_recorded(aws):
    """Such as HeadBucket, which botocore uses to find a bucket's region after a redirect."""
    aws("s3").create_bucket(Bucket="example-elsewhere")

    class Redirecting:
        def __init__(self, real):
            self.real = real

        def __getattr__(self, name):
            if name == "get_bucket_policy":
                def refused(**_):
                    raise CallNotAllowed("s3:HeadBucket")
                return refused
            return getattr(self.real, name)

    def clients(service, region=None):
        return Redirecting(aws(service, region)) if service == "s3" else aws(service, region)

    bot = make_user(aws, "example-bot", allow("s3:GetObject"))
    account = Collector(clients, ACCOUNT).collect()
    assert {"call": "s3:GetBucketPolicy", "code": "NotOnTheCallList"} in account.errors
    result = check_principal(account.users[bot], account, FakeSimulator(account))
    assert access(result, "s3", "read")["answer"] == CANNOT_TELL and not result["complete"]  # its policy may deny
    assert any("couldn't be read" in entry.get("detail", "") for entry in result["unknown"])
