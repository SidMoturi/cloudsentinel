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

from cloudsentinel.reach.account import Account, Collector, Principal, error_code
from cloudsentinel.reach.audit_profile import SSO, AuditProfile, AuditProfileRefused, inspect_audit_profile
from cloudsentinel.reach.contract import (
    ACCESS_KEY_ID,
    INTERFACE,
    LOGIN_SESSION,
    SSO_ROLE,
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
from cloudsentinel.reach.permissions import check_principal, find_principal
from cloudsentinel.reach.simulator import AwsSimulator

# When the list of ways to gain access in permissions.py was last checked against AWS's documentation.
ESCALATION_PATHS_CHECKED = "2026-12-15"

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


def failed(entry: dict, call: str, error: Exception, results: Results) -> tuple[dict, None]:
    code = error_code(error)
    results.errors.append({"call": call, "code": code})
    return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                    "unknown": [{"code": "missing_permission" if "Denied" in code else "call_failed", "detail": call}]}, None


def resolve_key(clients, identity: Identity, account: str, results: Results) -> tuple[dict, str | None]:
    """(the answer so far, the owner's user name). The key ID isn't used after this."""
    entry = {"ref": identity.ref}
    if identity.value.startswith("ASIA"):
        return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                        "unknown": [{"code": "temporary_key", "detail": "only AWS's activity logs link a temporary key to its owner"}]}, None
    try:
        key_account = clients("sts").get_access_key_info(AccessKeyId=identity.value)["Account"]
    except (ClientError, BotoCoreError) as error:
        return failed(entry, "sts:GetAccessKeyInfo", error, results)
    if key_account != account:
        return entry | {"resolved": {"status": "other_account"}, "complete": False,
                        "unknown": [{"code": "other_account", "detail": "the key belongs to another account"}]}, None
    try:
        last_used = clients("iam").get_access_key_last_used(AccessKeyId=identity.value)
    except ClientError as error:
        if error_code(error) == "NoSuchEntity":
            return entry | {"resolved": {"status": "not_found"}, "complete": False,
                            "unknown": [{"code": "no_owner_found", "detail": "no owner found. The key may have been deleted"}]}, None
        return failed(entry, "iam:GetAccessKeyLastUsed", error, results)
    except BotoCoreError as error:
        return failed(entry, "iam:GetAccessKeyLastUsed", error, results)
    user_name = str(last_used.get("UserName", ""))
    if user_name in ("root", "<root_account>"):  # how AWS names the root user here isn't confirmed
        return entry | {"resolved": {"status": "found", "type": "root", "arn": f"arn:aws:iam::{account}:root"}}, "root"
    if not user_name or "/" in user_name:
        return entry | {"resolved": {"status": "cannot_tell"}, "complete": False,
                        "unknown": [{"code": "no_owner_found", "detail": "AWS didn't name a user"}]}, None
    # The ARN is replaced by the real one, with the user's path, once the account's IAM is read.
    return entry | {"resolved": {"status": "found", "type": "user", "arn": f"arn:aws:iam::{account}:user/{user_name}"}}, user_name


def needs_account_data(identity: Identity, entry: dict, account: str) -> bool:
    if identity.kind == ACCESS_KEY_ID:
        return entry.get("resolved", {}).get("status") == "found"
    return not identity.account_id or identity.account_id == account


def matched(identity: Identity, entry: dict, owner: str | None, data: Account, simulator: AwsSimulator) -> dict:
    """The identity matched to the account's IAM, and what it can do."""
    if owner == "root" or (identity.kind == LOGIN_SESSION and identity.value.endswith(":root")):
        root = Principal(f"arn:aws:iam::{data.account_id}:root", "root", "root")
        return {"resolved": {"status": "found", "type": "root", "arn": root.arn}, **check_principal(root, data, simulator, known_admin=True)}
    principal = find_principal(data, identity.kind, identity.value, identity.role_name, owner or "")
    if principal is None:
        if "iam" in data.unread:
            return {"resolved": {"status": "cannot_tell"}, "complete": False,
                    "unknown": [{"code": "call_failed", "detail": "IAM couldn't be read"}]}
        code = "no_matching_role" if identity.kind == SSO_ROLE else "no_owner_found"
        return {"resolved": {"status": "not_found"}, "complete": False, "unknown": [{"code": code}]}
    return {"resolved": {"status": "found", "type": principal.kind, "arn": principal.arn},
            **check_principal(principal, data, simulator)}


def left_unanswered(reference: str, code: str, detail: str) -> dict:
    return {"ref": reference, "resolved": {"status": "cannot_tell"}, "complete": False, "unknown": [{"code": code, "detail": detail}]}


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
    created: dict[tuple[str, str], object] = {}

    def clients(service: str, region: str | None = None):
        key = (service, region or audit.region)
        if key not in created:
            created[key] = session.client(service, region_name=key[1], config=CLIENT_CONFIG)
        return created[key]

    def finish(status: str, results: Results, reason: str | None = None) -> dict:
        message = {"interface": INTERFACE, "version": request.version, "status": status,
                   "calls": {"made": guard.made, "limit": request.max_calls}, "identities": results.identities,
                   "errors": results.errors}
        if reason:
            message["stopped_because"] = reason
        if status != "stopped":
            message["account"] = request.expected_account
            message["escalation_paths_checked"] = ESCALATION_PATHS_CHECKED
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

    first_pass: list[tuple[Identity, dict, str | None]] = []
    try:
        for identity in request.identities:
            if identity.kind == ACCESS_KEY_ID:
                entry, owner = resolve_key(clients, identity, account, results)
            elif identity.account_id and identity.account_id != account:
                entry, owner = {"ref": identity.ref, "resolved": {"status": "other_account"}, "complete": False,
                                "unknown": [{"code": "other_account"}]}, None
            else:
                entry, owner = {"ref": identity.ref}, None
            first_pass.append((identity, entry, owner))
        data = None
        if any(needs_account_data(identity, entry, account) for identity, entry, _ in first_pass):
            data = Collector(clients, account).collect()
            results.errors += data.errors
        simulator = AwsSimulator(clients("iam"))
        for identity, entry, owner in first_pass:
            if data is None or not needs_account_data(identity, entry, account):
                results.identities.append(entry)
                continue
            try:
                results.identities.append({**entry, **matched(identity, entry, owner, data, simulator)})
            except (ClientError, BotoCoreError) as error:
                results.errors.append({"call": "iam:SimulatePrincipalPolicy", "code": error_code(error)})
                results.identities.append(left_unanswered(identity.ref, "missing_permission" if "Denied" in error_code(error)
                                                          else "call_failed", "iam:SimulatePrincipalPolicy"))
            except CallNotAllowed as error:
                results.errors.append({"call": str(error), "code": "NotOnTheCallList"})
                results.identities.append(left_unanswered(identity.ref, "call_failed", f"{error} isn't on the call list"))
    except (CallLimitReached, TimeLimitReached, CallNotAllowed) as error:
        if isinstance(error, CallNotAllowed):
            results.errors.append({"call": str(error), "code": "NotOnTheCallList"})
        code = "limit_reached" if isinstance(error, CallLimitReached) else "call_failed"
        answered = {entry["ref"] for entry in results.identities}
        found_so_far = {identity.ref: entry for identity, entry, _ in first_pass}
        for identity in request.identities:
            if identity.ref in answered:
                continue
            entry = found_so_far.get(identity.ref, {"ref": identity.ref, "resolved": {"status": "cannot_tell"}})
            # Who owns a key is kept: it was found before the limit was reached. What it can do wasn't checked.
            results.identities.append({**entry, "resolved": entry.get("resolved", {"status": "cannot_tell"}), "complete": False,
                                       "unknown": [*entry.get("unknown", []), {"code": code, "detail": f"stopped at {error}"}]})
    is_complete = not results.errors and all(entry["complete"] for entry in results.identities)
    return finish("complete" if is_complete else "partial", results)


__all__ = ["AuditProfileRefused", "AwsFiles", "make_plan", "run_plan"]
