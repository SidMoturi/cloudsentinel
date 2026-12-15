"""`cloudsentinel reach plan` and `reach run`.

plan makes no call: it checks the request and the audit profile, and lists the calls run may make. run repeats the
checks, refuses a plan that has changed, then confirms the account with one call and stops if it's the wrong one.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    SSOError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from cloudsentinel.reach.audit_profile import SSO, AuditProfile, AuditProfileRefused, inspect_audit_profile
from cloudsentinel.reach.contract import (
    ACCESS_KEY_ID,
    INTERFACE,
    BadRequest,
    Identity,
    Request,
    plan_id_for,
    stopped,
)
from cloudsentinel.reach.guard import (
    CALL_LIST,
    CLIENT_CONFIG,
    SSO_SIGN_IN,
    CallGuard,
    CallLimitReached,
    CallNotAllowed,
    TimeLimitReached,
    guarded_session,
    permission_name,
)

SIGN_IN_EXPIRED = (UnauthorizedSSOTokenError, TokenRetrievalError, SSOError, NoCredentialsError)


@dataclass(frozen=True)
class AwsFiles:
    config: Path
    credentials: Path

    @classmethod
    def in_home(cls) -> AwsFiles:
        """~/.aws, never a path from the environment, which is cleared first."""
        return cls(Path.home() / ".aws" / "config", Path.home() / ".aws" / "credentials")


def calls_for(audit: AuditProfile) -> list[tuple[str, str]]:
    return [call for call in CALL_LIST if call != SSO_SIGN_IN or audit.kind == SSO]


def make_plan(request: Request, files: AwsFiles) -> dict:
    """Raises AuditProfileRefused."""
    audit = inspect_audit_profile(request.profile, files.config, files.credentials, request.identities)
    calls = calls_for(audit)
    return {
        "interface": INTERFACE,
        "version": request.version,
        "plan_id": plan_id_for(request, audit.kind, [permission_name(call) for call in calls]),
        "audit": {"profile": audit.name, "kind": audit.kind, "account": audit.account},
        "calls": [{"call": permission_name(call), "purpose": CALL_LIST[call]} for call in calls],
        "max_calls": request.max_calls,
    }


@dataclass
class Results:
    identities: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)


def error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "Unknown"))[:100]
    return type(error).__name__


def failed(entry: dict, call: str, error: Exception, results: Results) -> dict:
    code = error_code(error)
    results.errors.append({"call": call, "code": code})
    return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                    "unknown": [{"code": "missing_permission" if "Denied" in code else "call_failed", "detail": call}]}


def resolve_key(clients, identity: Identity, account: str, results: Results) -> dict:
    """Which user owns an access key. The key ID isn't used after this."""
    entry = {"ref": identity.ref}
    if identity.value.startswith("ASIA"):
        return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                        "unknown": [{"code": "temporary_key", "detail": "only AWS's activity logs link a temporary key to its owner"}]}
    try:
        key_account = clients("sts").get_access_key_info(AccessKeyId=identity.value)["Account"]
    except (ClientError, BotoCoreError) as error:
        return failed(entry, "sts:GetAccessKeyInfo", error, results)
    if key_account != account:
        return entry | {"resolved": {"status": "other_account"}, "complete": False,
                        "unknown": [{"code": "other_account", "detail": "the key belongs to another account"}]}
    try:
        last_used = clients("iam").get_access_key_last_used(AccessKeyId=identity.value)
    except ClientError as error:
        if error_code(error) == "NoSuchEntity":
            return entry | {"resolved": {"status": "not_found"}, "complete": False,
                            "unknown": [{"code": "no_owner_found", "detail": "no owner found. The key may have been deleted"}]}
        return failed(entry, "iam:GetAccessKeyLastUsed", error, results)
    except BotoCoreError as error:
        return failed(entry, "iam:GetAccessKeyLastUsed", error, results)
    user_name = str(last_used.get("UserName", ""))
    if user_name in ("root", "<root_account>"):  # how AWS names the root user here isn't confirmed
        return entry | {"resolved": {"status": "found", "type": "root", "arn": f"arn:aws:iam::{account}:root"},
                        "complete": True, "is_admin": "yes"}
    if not user_name or "/" in user_name:
        return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                        "unknown": [{"code": "no_owner_found", "detail": "AWS didn't name a user"}]}
    # The user's path, if it has one, comes with the account's IAM details in the next step.
    return entry | {"resolved": {"status": "found", "type": "user", "arn": f"arn:aws:iam::{account}:user/{user_name}"},
                    "complete": False, "unknown": [{"code": "not_supported", "detail": "what the user can do isn't checked yet"}]}


def resolve_other(identity: Identity, account: str) -> dict:
    """Roles, SSO roles and logins. Matching them to IAM comes with the account's IAM details."""
    entry = {"ref": identity.ref}
    if identity.account_id and identity.account_id != account:
        return entry | {"resolved": {"status": "other_account"}, "complete": False,
                        "unknown": [{"code": "other_account"}]}
    return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                    "unknown": [{"code": "not_supported", "detail": "roles, SSO roles and logins aren't checked yet"}]}


def run_plan(request: Request, files: AwsFiles) -> dict:
    """Never raises for anything AWS does. Every answer it can't give is marked, never left out."""
    audit = inspect_audit_profile(request.profile, files.config, files.credentials, request.identities)
    calls = calls_for(audit)
    if request.expected_account is None or request.plan_id is None:
        raise BadRequest("reach run needs the plan_id from reach plan, and the account ID the person typed")
    if request.plan_id != plan_id_for(request, audit.kind, [permission_name(call) for call in calls]):
        return stopped("plan_changed", limit=request.max_calls)
    guard = CallGuard(frozenset(calls), request.max_calls, time.monotonic() + request.timeout_seconds)
    session = guarded_session(audit.name, audit.region, guard, str(files.config), str(files.credentials))
    created: dict[str, object] = {}

    def clients(service: str):
        if service not in created:
            created[service] = session.client(service, config=CLIENT_CONFIG)
        return created[service]

    def finish(status: str, results: Results, reason: str | None = None) -> dict:
        message = {"interface": INTERFACE, "version": request.version, "status": status,
                   "calls": {"made": guard.made, "limit": request.max_calls}, "identities": results.identities,
                   "errors": results.errors}
        if reason:
            message["stopped_because"] = reason
        if status != "stopped":
            message["account"] = request.expected_account
        return message

    results = Results()
    try:
        account = clients("sts").get_caller_identity()["Account"]
    except SIGN_IN_EXPIRED:
        return finish("stopped", results, "sign_in_expired")
    except CallNotAllowed:
        # Signing in needed a call that isn't on the list, such as refreshing an SSO login, which would rewrite ~/.aws.
        return finish("stopped", results, "sign_in_expired")
    except (CallLimitReached, TimeLimitReached) as error:
        return finish("stopped", results, "limit_reached" if isinstance(error, CallLimitReached) else "timeout")
    except (ClientError, BotoCoreError):
        return finish("stopped", results, "sign_in_expired")
    if account != request.expected_account:
        return finish("stopped", results, "wrong_account")

    for identity in request.identities:
        try:
            if identity.kind == ACCESS_KEY_ID:
                results.identities.append(resolve_key(clients, identity, account, results))
            else:
                results.identities.append(resolve_other(identity, account))
        except (CallLimitReached, TimeLimitReached) as error:
            code = "limit_reached" if isinstance(error, CallLimitReached) else "call_failed"
            results.identities.append({"ref": identity.ref, "resolved": {"status": "cannot_tell"}, "complete": False,
                                       "unknown": [{"code": code, "detail": str(error)}]})
        except CallNotAllowed as error:
            results.errors.append({"call": str(error), "code": "NotOnTheCallList"})
            results.identities.append({"ref": identity.ref, "resolved": {"status": "cannot_tell"}, "complete": False,
                                       "unknown": [{"code": "call_failed", "detail": f"{error} isn't on the call list"}]})
    is_complete = not results.errors and all(entry["complete"] for entry in results.identities)
    return finish("complete" if is_complete else "partial", results)


__all__ = ["AuditProfileRefused", "AwsFiles", "make_plan", "run_plan"]
