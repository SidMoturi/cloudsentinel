"""The audit profile: checked before any call, and refused unless it's a plain, read-only login of its own.

Only the settings named below are kept from ~/.aws/config and ~/.aws/credentials, and only for the audit profile. The
secret itself is loaded later by botocore, at sign-in, and never by this module.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from pathlib import Path

from cloudsentinel.reach.contract import ACCESS_KEY_ID, ACCOUNT_PATTERN, ARN_PATTERN, KEY_ID_PATTERN, LOGIN_SESSION, SSO_ROLE, Identity

KEPT_SETTINGS = frozenset({
    "aws_access_key_id", "role_arn", "source_profile", "credential_source", "sso_session", "sso_account_id",
    "sso_role_name", "sso_start_url", "login_session", "region",
})
PRESENCE_ONLY_SETTINGS = frozenset({"credential_process", "web_identity_token_file"})
MAXIMUM_FILE_CHARACTERS = 1_000_000

SSO, LOGIN, ACCESS_KEY = "sso", "login", "access_key"


class AuditProfileRefused(Exception):
    """Said before any call is made."""


@dataclass(frozen=True)
class AuditProfile:
    name: str
    kind: str
    account: str | None  # worked out without a call. None if it can't be
    region: str
    key_id: str = ""
    sso_role_name: str = ""
    login_arn: str = ""


def account_from_key_id(key_id: str) -> str | None:
    """The account an access key belongs to, from the key ID alone. AWS doesn't document this, so it's only shown to
    help the person check, and the first call confirms it."""
    if not KEY_ID_PATTERN.fullmatch(key_id) or len(key_id) != 20:
        return None
    try:
        decoded = base64.b32decode(key_id[4:])
    except (binascii.Error, ValueError):
        return None
    return f"{(int.from_bytes(decoded[:6], 'big') & 0x7FFFFFFFFF80) >> 7:012d}"


def kept_profile_settings(file_path: Path, section_name: str) -> dict[str, str]:
    """The kept settings of one section. Every other line is dropped as soon as its name is seen."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")[:MAXIMUM_FILE_CHARACTERS]
    except OSError:
        return {}
    kept: dict[str, str] = {}
    in_section = False
    for line in text.splitlines():
        if not line or line[0] in " \t":
            continue
        line = line.strip()
        if line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = " ".join(line[1:-1].split()) == section_name
            continue
        equals_at = line.find("=")
        if not in_section or equals_at < 0:
            continue
        name = line[:equals_at].strip().lower()
        if name in KEPT_SETTINGS:
            kept[name] = line[equals_at + 1:].strip()
        elif name in PRESENCE_ONLY_SETTINGS:
            kept[name] = "set"
    return kept


def inspect_audit_profile(profile_name: str, config_path: Path, credentials_path: Path,
                          identities: tuple[Identity, ...]) -> AuditProfile:
    if profile_name == "default":
        raise AuditProfileRefused("the default profile is what the AWS tools use when nothing is named, so an agent may "
                                  "use it too. Name a separate, read-only audit profile")
    settings = {**kept_profile_settings(config_path, f"profile {profile_name}"),
                **kept_profile_settings(credentials_path, profile_name)}
    if not settings:
        raise AuditProfileRefused(f"there's no profile named '{profile_name}' in ~/.aws")
    if any(name in settings for name in ("role_arn", "source_profile", "credential_source", "web_identity_token_file")):
        raise AuditProfileRefused("it signs in by assuming a role, which CloudSentinel never does. Use an SSO profile")
    if "credential_process" in settings:
        raise AuditProfileRefused("it runs a program to sign in, which CloudSentinel never does")
    region = settings.get("region") or "us-east-1"

    if "sso_session" in settings or "sso_account_id" in settings or "sso_start_url" in settings:
        account, role_name = settings.get("sso_account_id", ""), settings.get("sso_role_name", "")
        if not ACCOUNT_PATTERN.fullmatch(account) or not role_name:
            raise AuditProfileRefused("its SSO account or role name is missing")
        profile = AuditProfile(profile_name, SSO, account, region, sso_role_name=role_name)
    elif login_arn := settings.get("login_session", ""):
        if not ARN_PATTERN.fullmatch(login_arn):
            raise AuditProfileRefused("its login_session isn't an ARN")
        profile = AuditProfile(profile_name, LOGIN, login_arn.split(":")[4], region, login_arn=login_arn)
    elif key_id := settings.get("aws_access_key_id", ""):
        if not KEY_ID_PATTERN.fullmatch(key_id):
            raise AuditProfileRefused("its access key ID isn't one AWS gives out")
        profile = AuditProfile(profile_name, ACCESS_KEY, account_from_key_id(key_id), region, key_id=key_id)
    else:
        raise AuditProfileRefused("it has no login of a kind CloudSentinel accepts: SSO, aws login, or an access key")

    for identity in identities:
        same_key = identity.kind == ACCESS_KEY_ID and identity.value == profile.key_id
        same_sso_role = (identity.kind == SSO_ROLE and identity.account == profile.account
                         and identity.role_name == profile.sso_role_name)
        same_login = identity.kind == LOGIN_SESSION and identity.value == profile.login_arn
        if same_key or same_sso_role or same_login:
            raise AuditProfileRefused("it's also one of the identities being checked. The audit profile must be a "
                                      "login of its own, never an agent's")
    return profile
