"""cloudsentinel reach: the call list, the audit profile checks and key owners. Mocked AWS only, and sockets blocked,
so a test that forgets a mock fails instead of reaching AWS."""

import dataclasses
import io
import json
import os
import socket
import sys
from pathlib import Path

import boto3
import jsonschema
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel import cli
from cloudsentinel.reach.audit_profile import (
    ACCESS_KEY,
    LOGIN,
    SSO,
    AuditProfileRefused,
    account_from_key_id,
    inspect_audit_profile,
)
from cloudsentinel.reach.contract import BadRequest, Identity, parse_request
from cloudsentinel.reach.guard import (
    CALL_LIST,
    CallGuard,
    CallNotAllowed,
    guarded_session,
    permission_name,
    remove_aws_environment,
)
from cloudsentinel.reach import run
from cloudsentinel.reach.account import Collector
from cloudsentinel.reach.run import AwsFiles, Results, make_plan, resolve_key, run_plan
from tests.reach_fakes import FakeSimulator

CONTRACT = Path(__file__).parent / "fixtures" / "cloud-reach"
SCHEMA = json.loads((CONTRACT / "schema-v1.json").read_text())
MOTO_ACCOUNT = "123456789012"
AUDIT_KEY = "AKIAAUDITKEYSEXAMPLE"


@pytest.fixture(autouse=True)
def fake_simulator(monkeypatch):
    """moto has no policy simulator. The fake reads the account through moto, outside the guard."""
    def make(_iam_client):
        clients = lambda service, region=None: boto3.client(  # noqa: E731
            service, region_name=region or "us-east-1", aws_access_key_id="AKIASETUPKEYSEXAMPLE", aws_secret_access_key="fake")
        return FakeSimulator(Collector(clients, MOTO_ACCOUNT).collect())

    monkeypatch.setattr(run, "AwsSimulator", make)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("a test tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def write_aws_files(folder: Path, config: str, credentials: str = "") -> AwsFiles:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config").write_text(config)
    (folder / "credentials").write_text(credentials)
    return AwsFiles(folder / "config", folder / "credentials")


ACCESS_KEY_PROFILE = (
    "[profile security-audit]\nregion = us-east-1\n",
    f"[security-audit]\naws_access_key_id = {AUDIT_KEY}\naws_secret_access_key = fake-secret-for-tests\n",
)


def request_for(identities=(), profile="security-audit", max_calls=500, **audit) -> str:
    return json.dumps({
        "interface": "agentscan.cloud-reach", "version": 1, "provider": "aws",
        "audit": {"profile": profile, **audit}, "limits": {"max_calls": max_calls, "timeout_seconds": 60},
        "identities": list(identities),
    })


def planned_run(files: AwsFiles, identities=(), expected_account=MOTO_ACCOUNT, max_calls=500) -> tuple[dict, dict]:
    request = parse_request(request_for(identities, max_calls=max_calls))
    plan = make_plan(request, files)
    approved = dataclasses.replace(request, plan_id=plan["plan_id"], expected_account=expected_account)
    return plan, run_plan(approved, files)


def validate(message: dict, kind: str) -> None:
    jsonschema.Draft202012Validator({**SCHEMA, "$ref": f"#/$defs/{kind}"}).validate(message)


# ---------- the shared contract ----------

@pytest.mark.parametrize(("file_name", "kind"), [
    ("request-plan.json", "request"), ("request-run.json", "request"), ("versions.json", "versions"), ("plan.json", "plan"),
    ("response-partial.json", "response"), ("response-complete.json", "response"), ("response-wrong-account.json", "response"),
])
def test_shared_samples_match_the_schema(file_name, kind):
    validate(json.loads((CONTRACT / file_name).read_text()), kind)


@pytest.mark.parametrize("file_name", ["request-plan.json", "request-run.json"])
def test_sample_requests_parse(file_name):
    request = parse_request((CONTRACT / file_name).read_text())
    assert [identity.ref for identity in request.identities] == ["identity-1", "identity-2", "identity-3"]


@pytest.mark.parametrize("bad_identity", [
    {"ref": "identity-1", "kind": "access_key_id", "value": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
    {"ref": "identity-1", "kind": "secret_key", "value": "anything"},
    {"ref": "identity-1", "kind": "role_arn", "value": "not an arn"},
    {"ref": "../etc", "kind": "role_arn", "value": "arn:aws:iam::111122223333:role/example"},
    {"ref": "identity-1", "kind": "sso_role", "account": "1111", "role_name": "Example"},
])
def test_a_request_can_only_carry_identifiers(bad_identity):
    with pytest.raises(BadRequest):
        parse_request(request_for([bad_identity]))


@pytest.mark.parametrize("text", ["", "[]", "nope", '{"interface": "other", "version": 1}', "x" * 2_000_000,
                                  request_for().replace('"max_calls": 50', '"max_calls": true')])
def test_broken_requests_are_refused(text):
    with pytest.raises(BadRequest):
        parse_request(text)


def test_the_call_list_matches_the_shared_plan():
    """agentscan's tests check the same plan file against the list in its design, so the three agree."""
    planned = {entry["call"] for entry in json.loads((CONTRACT / "plan.json").read_text())["calls"]}
    assert {permission_name(call) for call in CALL_LIST} == planned


# ---------- the audit profile ----------

@pytest.mark.parametrize(("config", "credentials", "kind", "account"), [
    ("[profile security-audit]\nsso_session = x\nsso_account_id = 444455556666\nsso_role_name = SecurityAudit\n", "", SSO,
     "444455556666"),
    ("[profile security-audit]\nlogin_session = arn:aws:iam::444455556666:user/example-auditor\n", "", LOGIN, "444455556666"),
    (*ACCESS_KEY_PROFILE, ACCESS_KEY, account_from_key_id(AUDIT_KEY)),
])
def test_accepted_audit_profiles(tmp_path, config, credentials, kind, account):
    profile = inspect_audit_profile("security-audit", *dataclasses.astuple(write_aws_files(tmp_path, config, credentials)), ())
    assert (profile.kind, profile.account) == (kind, account)


@pytest.mark.parametrize(("profile_name", "config", "reason"), [
    ("default", "[default]\nsso_account_id = 444455556666\n", "default profile"),
    ("missing", "", "no profile named"),
    ("audit", "[profile audit]\nrole_arn = arn:aws:iam::444455556666:role/x\nsource_profile = base\n", "assuming a role"),
    ("audit", "[profile audit]\nsource_profile = base\n", "assuming a role"),
    ("audit", "[profile audit]\ncredential_source = Ec2InstanceMetadata\n", "assuming a role"),
    ("audit", "[profile audit]\nweb_identity_token_file = /x\n", "assuming a role"),
    ("audit", "[profile audit]\ncredential_process = /bin/echo\n", "runs a program"),
    ("audit", "[profile audit]\nregion = us-east-1\n", "no login of a kind"),
    ("audit", "[profile audit]\nsso_session = x\n", "SSO account or role name is missing"),
])
def test_refused_audit_profiles(tmp_path, profile_name, config, reason):
    with pytest.raises(AuditProfileRefused, match=reason):
        inspect_audit_profile(profile_name, *dataclasses.astuple(write_aws_files(tmp_path, config)), ())


@pytest.mark.parametrize("identity", [
    Identity("identity-1", "access_key_id", value=AUDIT_KEY),
])
def test_the_audit_profile_cannot_be_one_being_checked(tmp_path, identity):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    with pytest.raises(AuditProfileRefused, match="one of the identities"):
        inspect_audit_profile("security-audit", files.config, files.credentials, (identity,))


def test_an_sso_audit_role_cannot_be_one_being_checked(tmp_path):
    files = write_aws_files(tmp_path, "[profile security-audit]\nsso_session = x\nsso_account_id = 444455556666\n"
                                      "sso_role_name = SecurityAudit\n")
    same = Identity("identity-1", "sso_role", account="444455556666", role_name="SecurityAudit")
    with pytest.raises(AuditProfileRefused, match="one of the identities"):
        inspect_audit_profile("security-audit", files.config, files.credentials, (same,))


def test_the_audit_reader_keeps_no_secret(tmp_path):
    from cloudsentinel.reach.audit_profile import kept_profile_settings
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    assert kept_profile_settings(files.credentials, "security-audit") == {"aws_access_key_id": AUDIT_KEY}


def test_account_from_a_key_id():
    assert account_from_key_id("AKIAIOSFODNN7EXAMPLE") == "581039954779"  # the published decoding of AWS's example key
    assert account_from_key_id("AKIA0000000000000000") is None  # 0 isn't base32, so it can't be decoded


# ---------- the call list, enforced ----------

def guarded(files: AwsFiles, profile="security-audit", allowed=frozenset(CALL_LIST), max_calls=50) -> tuple:
    guard = CallGuard(allowed, max_calls, deadline=float("inf"))
    return guard, guarded_session(profile, "us-east-1", guard, str(files.config), str(files.credentials))


@pytest.mark.parametrize(("service", "method", "arguments"), [
    ("iam", "create_user", {"UserName": "example"}),
    ("iam", "create_access_key", {"UserName": "example"}),
    ("secretsmanager", "get_secret_value", {"SecretId": "example"}),
    ("s3", "get_object", {"Bucket": "example", "Key": "example"}),
    ("sts", "assume_role", {"RoleArn": "arn:aws:iam::123456789012:role/example", "RoleSessionName": "example"}),
])
def test_every_call_not_on_the_list_is_blocked(tmp_path, service, method, arguments):
    guard, session = guarded(write_aws_files(tmp_path, *ACCESS_KEY_PROFILE))
    with mock_aws():
        with pytest.raises(CallNotAllowed):
            getattr(session.client(service), method)(**arguments)
        assert guard.made == 0
        if service == "iam":  # and moto never saw it
            import boto3
            unguarded = boto3.client("iam", region_name="us-east-1", aws_access_key_id="AKIACHECKKEYSEXAMPLE",
                                     aws_secret_access_key="fake")
            assert unguarded.list_users()["Users"] == []


def test_listed_calls_go_through_and_are_counted(tmp_path):
    guard, session = guarded(write_aws_files(tmp_path, *ACCESS_KEY_PROFILE))
    with mock_aws():
        assert session.client("sts").get_caller_identity()["Account"] == MOTO_ACCOUNT
    assert guard.log == ["sts:GetCallerIdentity"]


def test_the_call_limit_holds(tmp_path):
    from cloudsentinel.reach.guard import CallLimitReached
    guard, session = guarded(write_aws_files(tmp_path, *ACCESS_KEY_PROFILE), max_calls=1)
    with mock_aws():
        session.client("sts").get_caller_identity()
        with pytest.raises(CallLimitReached):
            session.client("sts").get_caller_identity()
    assert guard.made == 1


# moto hands out credentials of its own, so these look at the sign-in chain directly, with sockets blocked.

def test_only_the_kept_sign_in_methods_are_in_the_chain(tmp_path):
    _, session = guarded(write_aws_files(tmp_path, *ACCESS_KEY_PROFILE))
    resolver = session._session.get_component("credential_provider")
    assert [provider.METHOD for provider in resolver.providers] == ["sso", "shared-credentials-file", "login", "config-file"]


def test_no_role_is_ever_assumed(tmp_path):
    """Even a role profile that got past the checks can't sign in: assuming a role isn't in the chain."""
    files = write_aws_files(
        tmp_path, "[profile audit]\nrole_arn = arn:aws:iam::123456789012:role/example\nsource_profile = base\n",
        "[base]\naws_access_key_id = AKIABASEKEYSEXAMPLE\naws_secret_access_key = fake-secret-for-tests\n")
    guard, session = guarded(files, profile="audit")
    assert session.get_credentials() is None and guard.log == []


def test_no_program_is_ever_run(tmp_path):
    marker = tmp_path / "it-ran"
    files = write_aws_files(tmp_path / "aws", f"[profile audit]\ncredential_process = /usr/bin/touch {marker}\n")
    guard, session = guarded(files, profile="audit")
    assert session.get_credentials() is None
    assert not marker.exists() and guard.log == []


def test_a_custom_endpoint_is_ignored(tmp_path):
    config, credentials = ACCESS_KEY_PROFILE
    files = write_aws_files(tmp_path, config + "endpoint_url = http://127.0.0.1:9\n", credentials)
    guard, session = guarded(files)
    with mock_aws():  # sockets are blocked, so following the setting would fail
        assert session.client("sts").get_caller_identity()["Account"] == MOTO_ACCOUNT


def test_aws_variables_are_removed(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAAGENTSKEYEXAMPLE")
    monkeypatch.setenv("AWS_PROFILE", "agent")
    monkeypatch.setenv("AWS_CONFIG_FILE", "/tmp/agent-config")
    remove_aws_environment()
    assert {name: value for name, value in os.environ.items() if name.startswith("AWS_")} == {"AWS_EC2_METADATA_DISABLED": "true"}


# ---------- plan and run ----------

def test_the_plan_matches_the_schema_and_makes_no_call(tmp_path):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    plan = make_plan(parse_request(request_for([{"ref": "identity-1", "kind": "access_key_id", "value": "AKIAIOSFODNN7EXAMPLE"}])), files)
    validate(plan, "plan")
    assert "sso:GetRoleCredentials" not in {entry["call"] for entry in plan["calls"]}  # only for an SSO audit profile
    assert plan["audit"] == {"profile": "security-audit", "kind": "access_key", "account": account_from_key_id(AUDIT_KEY)}


def test_a_changed_plan_is_refused_before_any_call(tmp_path):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    request = parse_request(request_for())
    plan = make_plan(request, files)
    changed = dataclasses.replace(request, plan_id=plan["plan_id"], expected_account=MOTO_ACCOUNT, max_calls=5000)
    with mock_aws():
        response = run_plan(changed, files)
    assert (response["status"], response["stopped_because"], response["calls"]["made"]) == ("stopped", "plan_changed", 0)


def test_a_run_needs_a_plan_and_a_typed_account(tmp_path):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    with pytest.raises(BadRequest):
        run_plan(parse_request(request_for()), files)


def test_the_wrong_account_stops_after_one_call(tmp_path):
    with mock_aws():
        _, response = planned_run(write_aws_files(tmp_path, *ACCESS_KEY_PROFILE), expected_account="111122223333")
    validate(response, "response")
    assert (response["status"], response["stopped_because"], response["calls"]["made"]) == ("stopped", "wrong_account", 1)


def test_key_owners(tmp_path):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    with mock_aws():
        iam = boto3.client("iam", region_name="us-east-1", aws_access_key_id="AKIASETUPKEYSEXAMPLE", aws_secret_access_key="fake")
        iam.create_user(UserName="example-bot", Path="/bots/")
        owned_key = iam.create_access_key(UserName="example-bot")["AccessKey"]["AccessKeyId"]
        _, response = planned_run(files, [
            {"ref": "identity-1", "kind": "access_key_id", "value": owned_key},
            {"ref": "identity-2", "kind": "access_key_id", "value": "AKIADELETEDKEYEXAMPLE"},
            {"ref": "identity-3", "kind": "access_key_id", "value": "ASIATEMPORARYEXAMPLE"},
            {"ref": "identity-4", "kind": "role_arn", "value": "arn:aws:iam::999988887777:role/elsewhere"},
        ])
    validate(response, "response")
    by_reference = {entry["ref"]: entry for entry in response["identities"]}
    assert by_reference["identity-1"]["resolved"] == {"status": "found", "type": "user",
                                                      "arn": f"arn:aws:iam::{MOTO_ACCOUNT}:user/bots/example-bot"}  # its real path
    assert by_reference["identity-1"]["is_admin"] == "no" and by_reference["identity-1"]["complete"]
    assert by_reference["identity-2"]["resolved"] == {"status": "not_found"}
    assert by_reference["identity-3"]["unknown"][0]["code"] == "temporary_key"
    assert by_reference["identity-4"]["resolved"] == {"status": "other_account"}
    assert response["status"] == "partial"  # the deleted, temporary and other-account keys can't be answered
    assert response["escalation_paths_checked"] == run.ESCALATION_PATHS_CHECKED
    assert owned_key not in json.dumps(response) and "AKIADELETEDKEYEXAMPLE" not in json.dumps(response)


class FakeClients:
    """Answers the two key-owner calls however a test wants. moto always gives its own account."""

    def __init__(self, account="999988887777", last_used_error=None):
        self.account, self.last_used_error = account, last_used_error

    def __call__(self, service):
        return self

    def get_access_key_info(self, AccessKeyId):  # noqa: N803 - botocore's argument name
        return {"Account": self.account}

    def get_access_key_last_used(self, AccessKeyId):  # noqa: N803
        if self.last_used_error:
            raise ClientError({"Error": {"Code": self.last_used_error}}, "GetAccessKeyLastUsed")
        return {"UserName": "root"}


def test_a_key_from_another_account_stops_there():
    results = Results()
    entry, owner = resolve_key(FakeClients(), Identity("identity-1", "access_key_id", value="AKIAIOSFODNN7EXAMPLE"), MOTO_ACCOUNT, results)
    assert entry["resolved"] == {"status": "other_account"} and owner is None and not results.errors


def test_a_denied_call_is_cannot_tell_not_no():
    results = Results()
    entry, _ = resolve_key(FakeClients(MOTO_ACCOUNT, "AccessDenied"),
                           Identity("identity-1", "access_key_id", value="AKIAIOSFODNN7EXAMPLE"), MOTO_ACCOUNT, results)
    assert entry["resolved"]["status"] == "cannot_tell" and entry["complete"] is False
    assert entry["unknown"] == [{"code": "missing_permission", "detail": "iam:GetAccessKeyLastUsed"}]
    assert results.errors == [{"call": "iam:GetAccessKeyLastUsed", "code": "AccessDenied"}]


def test_a_root_key_is_full_access():
    entry, owner = resolve_key(FakeClients(MOTO_ACCOUNT), Identity("identity-1", "access_key_id", value="AKIAIOSFODNN7EXAMPLE"),
                               MOTO_ACCOUNT, Results())
    assert entry["resolved"]["type"] == "root" and owner == "root"
    root = run.matched(Identity("identity-1", "access_key_id", value="AKIAIOSFODNN7EXAMPLE"), entry, owner,
                       run.Account(MOTO_ACCOUNT), FakeSimulator(run.Account(MOTO_ACCOUNT)))
    assert root["is_admin"] == "yes" and root["resolved"]["arn"] == f"arn:aws:iam::{MOTO_ACCOUNT}:root"


@pytest.fixture
def guards(monkeypatch):
    """Every CallGuard a run makes, to read its log."""
    made = []
    real = run.CallGuard

    def recorded(*arguments, **keywords):
        made.append(real(*arguments, **keywords))
        return made[-1]

    monkeypatch.setattr(run, "CallGuard", recorded)
    return made


def example_account():
    """A key's user, a role, an SSO role and a login user, with a bucket and a secret whose value must never be read."""
    def client(service):
        return boto3.client(service, region_name="us-east-1", aws_access_key_id="AKIASETUPKEYSEXAMPLE", aws_secret_access_key="fake")

    iam = client("iam")
    trust_account = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{MOTO_ACCOUNT}:root"}, "Action": "sts:AssumeRole"}]})
    read_reports = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-reports/*"}]})
    iam.create_user(UserName="example-bot")
    iam.put_user_policy(UserName="example-bot", PolicyName="read-reports", PolicyDocument=read_reports)
    key = iam.create_access_key(UserName="example-bot")["AccessKey"]["AccessKeyId"]
    iam.create_role(RoleName="example-deploy", AssumeRolePolicyDocument=trust_account)
    iam.create_role(RoleName="AWSReservedSSO_ExampleDeveloper_0123456789abcdef", Path="/aws-reserved/sso.amazonaws.com/",
                    AssumeRolePolicyDocument=trust_account)
    iam.create_user(UserName="example-person")
    client("s3").create_bucket(Bucket="example-reports")
    client("secretsmanager").create_secret(Name="example/db", SecretString="PLANTED-SECRET-VALUE")
    return key


def test_a_full_run_answers_every_kind_of_identity(tmp_path, guards):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    with mock_aws():
        key = example_account()
        _, response = planned_run(files, [
            {"ref": "identity-1", "kind": "access_key_id", "value": key},
            {"ref": "identity-2", "kind": "role_arn", "value": f"arn:aws:iam::{MOTO_ACCOUNT}:role/example-deploy"},
            {"ref": "identity-3", "kind": "sso_role", "account": MOTO_ACCOUNT, "role_name": "ExampleDeveloper"},
            {"ref": "identity-4", "kind": "login_session", "value": f"arn:aws:iam::{MOTO_ACCOUNT}:user/example-person"},
            {"ref": "identity-5", "kind": "sso_role", "account": MOTO_ACCOUNT, "role_name": "ExampleViewer"},
        ])
    validate(response, "response")
    by_reference = {entry["ref"]: entry for entry in response["identities"]}
    assert by_reference["identity-1"]["resolved"]["arn"] == f"arn:aws:iam::{MOTO_ACCOUNT}:user/example-bot"
    assert by_reference["identity-2"]["resolved"]["arn"] == f"arn:aws:iam::{MOTO_ACCOUNT}:role/example-deploy"
    assert by_reference["identity-3"]["resolved"]["arn"].endswith("role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_ExampleDeveloper_0123456789abcdef")
    assert by_reference["identity-4"]["resolved"]["arn"] == f"arn:aws:iam::{MOTO_ACCOUNT}:user/example-person"
    assert by_reference["identity-5"] == {"ref": "identity-5", "resolved": {"status": "not_found"}, "complete": False,
                                          "unknown": [{"code": "no_matching_role"}]}
    reads = {entry["service"]: entry for entry in by_reference["identity-1"]["access"] if entry["action"] == "read"}
    assert (reads["s3"]["answer"], reads["s3"]["resources"], reads["secretsmanager"]["answer"]) == ("yes", ["example-reports"], "no")
    assert response["status"] == "partial"  # identity-5 has no role
    sent = [call for guard in guards for call in guard.log]
    allowed = {permission_name(call) for call in run.CALL_LIST}
    assert sent and set(sent) <= allowed, set(sent) - allowed
    assert response["calls"]["made"] == len(sent)
    assert "PLANTED-SECRET-VALUE" not in json.dumps(response) and key not in json.dumps(response)


def test_reaching_the_call_limit_keeps_what_was_found(tmp_path):
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    with mock_aws():
        key = example_account()
        _, response = planned_run(files, [{"ref": "identity-1", "kind": "access_key_id", "value": key}], max_calls=5)
    validate(response, "response")
    entry = response["identities"][0]
    assert entry["resolved"]["status"] == "found" and entry["complete"] is False  # the owner was found in the first 3 calls
    assert entry["unknown"][-1]["code"] == "limit_reached" and response["status"] == "partial"
    assert response["calls"] == {"made": 5, "limit": 5}


def test_a_denied_simulator_is_cannot_tell(tmp_path, monkeypatch):
    class Denied:
        def __init__(self, _iam_client):
            pass

        def ask(self, *_):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "SimulatePrincipalPolicy")

    monkeypatch.setattr(run, "AwsSimulator", Denied)
    files = write_aws_files(tmp_path, *ACCESS_KEY_PROFILE)
    with mock_aws():
        key = example_account()
        _, response = planned_run(files, [{"ref": "identity-1", "kind": "access_key_id", "value": key}])
    validate(response, "response")
    assert response["identities"][0]["unknown"] == [{"code": "missing_permission", "detail": "iam:SimulatePrincipalPolicy"}]
    assert {"call": "iam:SimulatePrincipalPolicy", "code": "AccessDenied"} in response["errors"]
    assert response["status"] == "partial"


def test_an_expired_sso_login_stops_without_touching_aws_files(tmp_path):
    files = write_aws_files(tmp_path, "[profile security-audit]\nsso_session = example\nsso_account_id = 123456789012\n"
                                      "sso_role_name = SecurityAudit\n\n[sso-session example]\n"
                                      "sso_start_url = https://example.awsapps.com/start\nsso_region = us-east-1\n")
    before = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    _, response = planned_run(files)  # no moto: there's no SSO login to use, and sockets are blocked
    assert (response["status"], response["stopped_because"]) == ("stopped", "sign_in_expired")
    assert response["calls"]["made"] <= 1  # counted when it's about to go, and signing in stopped it
    assert before == {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}


# ---------- the command ----------

def run_command(monkeypatch, capsys, action: str, stdin: str, files: AwsFiles | None = None) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    if files:
        monkeypatch.setattr(AwsFiles, "in_home", classmethod(lambda cls: files))
    exit_code = cli.main(["reach", action])
    output = capsys.readouterr()
    return exit_code, output.out, output.err


def test_versions_command(monkeypatch, capsys):
    exit_code, out, _ = run_command(monkeypatch, capsys, "versions", "")
    validate(json.loads(out), "versions")
    assert exit_code == 0


def test_a_refused_profile_is_said_on_stderr_and_stopped_on_stdout(monkeypatch, capsys, tmp_path):
    files = write_aws_files(tmp_path, "[profile security-audit]\ncredential_process = /bin/echo\n")
    exit_code, out, err = run_command(monkeypatch, capsys, "plan", request_for(), files)
    assert exit_code == 0 and json.loads(out)["stopped_because"] == "audit_profile_refused"
    assert "runs a program" in err


def test_stdout_holds_only_json(monkeypatch, capsys, tmp_path):
    exit_code, out, _ = run_command(monkeypatch, capsys, "plan", request_for(), write_aws_files(tmp_path, *ACCESS_KEY_PROFILE))
    validate(json.loads(out), "plan")
    assert exit_code == 0 and out.count("\n") == 1
