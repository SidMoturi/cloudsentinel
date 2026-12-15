"""The JSON agentscan sends, checked field by field, and the JSON sent back.

The schema lives in tests/fixtures/cloud-reach/schema-v1.json, which agentscan keeps an identical copy of. This module
doesn't need jsonschema: a request is small, and every field is checked by hand against the same rules.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

INTERFACE = "agentscan.cloud-reach"
SUPPORTED_VERSIONS = (1,)
MAXIMUM_REQUEST_CHARACTERS = 1_000_000
MAXIMUM_IDENTITIES = 100

ACCOUNT_PATTERN = re.compile(r"[0-9]{12}")
ARN_PATTERN = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+::[0-9]{12}:\S{1,1000}")
KEY_ID_PATTERN = re.compile(r"A[KS]IA[A-Z0-9]{12,124}")
REFERENCE_PATTERN = re.compile(r"identity-[0-9]{1,4}")
PROFILE_PATTERN = re.compile(r"[A-Za-z0-9_.@+-]{1,128}")
ROLE_NAME_PATTERN = re.compile(r"[\w+=,.@-]{1,64}")
PLAN_ID_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")

ACCESS_KEY_ID, ROLE_ARN, LOGIN_SESSION, SSO_ROLE = "access_key_id", "role_arn", "login_session", "sso_role"


class BadRequest(Exception):
    """The request isn't one this version understands. Nothing is called."""


@dataclass(frozen=True)
class Identity:
    ref: str
    kind: str
    value: str = ""
    account: str = ""
    role_name: str = ""

    @property
    def account_id(self) -> str:
        """The account the identity is in, where the request says so."""
        if self.kind == SSO_ROLE:
            return self.account
        if self.kind in (ROLE_ARN, LOGIN_SESSION):
            return self.value.split(":")[4]
        return ""

    def as_json(self) -> dict:
        if self.kind == SSO_ROLE:
            return {"ref": self.ref, "kind": self.kind, "account": self.account, "role_name": self.role_name}
        return {"ref": self.ref, "kind": self.kind, "value": self.value}


@dataclass(frozen=True)
class Request:
    version: int
    profile: str
    max_calls: int
    timeout_seconds: int
    identities: tuple[Identity, ...]
    expected_account: str | None = None
    plan_id: str | None = None


def text_field(container: dict, name: str, pattern: re.Pattern, where: str) -> str:
    value = container.get(name)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise BadRequest(f"{where}.{name} is missing or isn't the right shape")
    return value


def whole_number(container: dict, name: str, lowest: int, highest: int) -> int:
    value = container.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or not lowest <= value <= highest:
        raise BadRequest(f"limits.{name} must be a whole number from {lowest} to {highest}")
    return value


def parse_identity(entry, position: int) -> Identity:
    where = f"identities[{position}]"
    if not isinstance(entry, dict):
        raise BadRequest(f"{where} isn't an object")
    reference = text_field(entry, "ref", REFERENCE_PATTERN, where)
    kind = entry.get("kind")
    if kind == ACCESS_KEY_ID:
        return Identity(reference, kind, value=text_field(entry, "value", KEY_ID_PATTERN, where))
    if kind in (ROLE_ARN, LOGIN_SESSION):
        return Identity(reference, kind, value=text_field(entry, "value", ARN_PATTERN, where))
    if kind == SSO_ROLE:
        return Identity(reference, kind, account=text_field(entry, "account", ACCOUNT_PATTERN, where),
                        role_name=text_field(entry, "role_name", ROLE_NAME_PATTERN, where))
    raise BadRequest(f"{where}.kind isn't one this version knows")


def read_version(data: dict) -> int:
    if data.get("interface") != INTERFACE:
        raise BadRequest(f"this isn't an {INTERFACE} request")
    version = data.get("version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise BadRequest("version must be a whole number")
    return version


def parse_request(text: str) -> Request:
    """Raises BadRequest, or a NoCommonVersion if the version isn't supported, so the caller can say which."""
    if len(text) > MAXIMUM_REQUEST_CHARACTERS:
        raise BadRequest("the request is too big")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise BadRequest("the request isn't JSON") from None
    if not isinstance(data, dict):
        raise BadRequest("the request isn't a JSON object")
    version = read_version(data)
    if version not in SUPPORTED_VERSIONS:
        raise NoCommonVersion(version)
    if data.get("provider") != "aws":
        raise BadRequest("provider must be aws")
    audit, limits, identities = data.get("audit"), data.get("limits"), data.get("identities")
    if not isinstance(audit, dict) or not isinstance(limits, dict) or not isinstance(identities, list):
        raise BadRequest("audit, limits and identities are needed")
    if len(identities) > MAXIMUM_IDENTITIES:
        raise BadRequest(f"at most {MAXIMUM_IDENTITIES} identities")
    parsed = tuple(parse_identity(entry, position) for position, entry in enumerate(identities))
    if len({identity.ref for identity in parsed}) != len(parsed):
        raise BadRequest("two identities have the same ref")
    return Request(
        version=version,
        profile=text_field(audit, "profile", PROFILE_PATTERN, "audit"),
        expected_account=text_field(audit, "expected_account", ACCOUNT_PATTERN, "audit") if "expected_account" in audit else None,
        plan_id=text_field(data, "plan_id", PLAN_ID_PATTERN, "request") if "plan_id" in data else None,
        max_calls=whole_number(limits, "max_calls", 1, 5000),
        timeout_seconds=whole_number(limits, "timeout_seconds", 1, 3600),
        identities=parsed,
    )


class NoCommonVersion(BadRequest):
    def __init__(self, version: int):
        super().__init__(f"version {version} isn't supported. This CloudSentinel supports {list(SUPPORTED_VERSIONS)}: "
                         "update whichever of agentscan and CloudSentinel is older")


def plan_id_for(request: Request, audit_kind: str, calls: list[str]) -> str:
    """Changes if anything that decides which calls are made changes. The typed account isn't part of it."""
    canonical = json.dumps({
        "version": request.version, "profile": request.profile, "audit_kind": audit_kind,
        "limits": [request.max_calls, request.timeout_seconds],
        "identities": [identity.as_json() for identity in request.identities], "calls": calls,
    }, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def versions_message() -> dict:
    return {"interface": INTERFACE, "versions": list(SUPPORTED_VERSIONS)}


def stopped(reason: str, calls_made: int = 0, limit: int = 1) -> dict:
    return {"interface": INTERFACE, "version": SUPPORTED_VERSIONS[-1], "status": "stopped", "stopped_because": reason,
            "calls": {"made": calls_made, "limit": limit}, "identities": []}
