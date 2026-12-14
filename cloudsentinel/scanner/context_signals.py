"""Context signals.

Computes the three risk-context properties of a resource once, at scan time:
  - is_exposed: reachable from the internet (per-resource-type logic)
  - is_sensitive: holds/touches valuable data (inferred from tags)
  - blast_radius: how powerful this resource is in isolation ("low"/"high")

These are stamped onto every resource during scanning so that both the policy
engine and the risk scorer read a single source of truth rather than each
recomputing exposure/sensitivity independently.

The full blast-radius idea (what a compromised resource can reach across the
account) needs the relationship graph and comes later; here it is the resource's
own privilege level.
"""

from __future__ import annotations

from cloudsentinel.scanner.models import Resource


# Tag keys/values that suggest a resource holds or touches sensitive data.
_SENSITIVE_ENV_VALUES = {"production", "prod", "prd"}
_SENSITIVE_TAG_KEYS = {"dataclassification", "data-classification", "sensitivity", "pii"}
_SENSITIVE_TAG_VALUES = {"confidential", "restricted", "secret", "sensitive", "pii"}


# Where an identity's permissions come from. Only users get any from groups.
IDENTITY_POLICY_SETS = ("inline_policies", "attached_policies", "group_policies")


def compute_signals(resource: Resource) -> dict:
    """Return the context signals for a resource as a dict."""
    return {
        "is_exposed": _is_exposed(resource),
        "is_sensitive": _is_sensitive(resource),
        "blast_radius": _blast_radius(resource),
    }


def _is_exposed(resource: Resource) -> bool:
    """Is this resource reachable from the internet? Per-type logic."""
    cfg = resource.configuration
    rtype = resource.resource_type

    if rtype == "aws.s3.bucket":
        # Exposed if not fully public-access-blocked.
        if "public_access_block" not in cfg:
            return False  # couldn't be read, which the scan reports as an error
        pab = cfg["public_access_block"]
        if pab is None:
            return True
        return not (
            pab.get("BlockPublicAcls") is True
            and pab.get("BlockPublicPolicy") is True
            and pab.get("IgnorePublicAcls") is True
            and pab.get("RestrictPublicBuckets") is True
        )

    if rtype == "aws.rds.instance":
        return cfg.get("publicly_accessible", False) is True

    if rtype == "aws.ec2.instance":
        return cfg.get("has_public_ip", False) is True

    if rtype == "aws.ec2.security_group":
        # Exposed if any ingress rule is open to the world.
        return any(rule.get("open_to_world") for rule in cfg.get("ingress_rules", []))

    # IAM is not "internet-exposed" in the network sense.
    return False


def _is_sensitive(resource: Resource) -> bool:
    """Infer sensitivity from tags. A weak heuristic, by design: absence of a
    signal means 'unknown', which we treat as not-sensitive for scoring."""
    tags = {k.lower(): str(v).lower() for k, v in resource.tags.items()}

    # Environment tag indicating production.
    for env_key in ("environment", "env", "stage"):
        if tags.get(env_key) in _SENSITIVE_ENV_VALUES:
            return True

    # Explicit data-classification style tags.
    for key, value in tags.items():
        if key in _SENSITIVE_TAG_KEYS:
            return True
        if value in _SENSITIVE_TAG_VALUES:
            return True

    return False


def _blast_radius(resource: Resource) -> str:
    """How powerful is this resource in isolation? 'high', 'low', or 'unknown' when
    part of an identity's permissions couldn't be read.

    In v1 this mostly distinguishes privileged IAM principals from everything
    else. A principal with a wildcard-admin or broadly-permissive policy has a
    high blast radius; a single bucket or instance does not, on its own.
    """
    rtype = resource.resource_type
    cfg = resource.configuration

    if rtype in ("aws.iam.role", "aws.iam.user"):
        if _has_broad_permissions(cfg):
            return "high"
        if _has_unread_permissions(resource):
            return "unknown"

    return "low"


def _has_broad_permissions(cfg: dict) -> bool:
    """True if any attached or inline policy grants wildcard-ish admin."""
    for policy_set in IDENTITY_POLICY_SETS:
        for policy in cfg.get(policy_set, []):
            doc = policy.get("document")
            if not doc:
                continue
            statements = doc.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            for stmt in statements:
                if stmt.get("Effect") != "Allow":
                    continue
                if _is_wildcard(stmt.get("Action")):
                    return True
    return False


def _has_unread_permissions(resource: Resource) -> bool:
    cfg = resource.configuration
    expected = IDENTITY_POLICY_SETS if resource.resource_type == "aws.iam.user" else IDENTITY_POLICY_SETS[:2]
    return any(
        policy_set not in cfg or any(policy.get("document") is None for policy in cfg[policy_set])
        for policy_set in expected
    )


def _is_wildcard(action) -> bool:
    """True if an Action field is '*' (string) or contains '*' (list)."""
    if action == "*":
        return True
    if isinstance(action, list) and "*" in action:
        return True
    return False
