"""Security group collector.

Pulls every security group across all regions. Security groups are AWS's
virtual firewalls, and the classic misconfiguration is a rule that opens a
sensitive port (22 SSH, 3389 RDP, 3306 MySQL) to 0.0.0.0/0 (the entire internet).

Unlike IAM and S3, security groups are regional, so we iterate every enabled
region. We normalize the ingress/egress rules into a flat, policy-friendly shape.
"""

from __future__ import annotations

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource, normalize_tags


def collect_security_groups(factory: AwsClientFactory) -> list[Resource]:
    """Return one Resource per security group across all enabled regions."""
    account_id = factory.account_id()
    resources: list[Resource] = []

    for region in _enabled_regions(factory):
        ec2 = factory.get_client("ec2", region=region)
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                resources.append(
                    Resource(
                        resource_id=sg["GroupId"],
                        resource_type="aws.ec2.security_group",
                        account_id=account_id,
                        region=region,
                        name=sg.get("GroupName"),
                        tags=normalize_tags(sg.get("Tags")),
                        relationships=[sg["VpcId"]] if sg.get("VpcId") else [],
                        configuration={
                            "description": sg.get("Description"),
                            "vpc_id": sg.get("VpcId"),
                            "ingress_rules": _normalize_rules(sg.get("IpPermissions", [])),
                            "egress_rules": _normalize_rules(sg.get("IpPermissionsEgress", [])),
                            # Derived counts so policies can check emptiness with
                            # the numeric operators (same pattern as key age_days).
                            "ingress_rule_count": len(sg.get("IpPermissions", [])),
                            "egress_rule_count": len(sg.get("IpPermissionsEgress", [])),
                        },
                    )
                )
    return resources


def _normalize_rules(rules: list[dict]) -> list[dict]:
    """Flatten AWS's nested rule format into something a policy can scan easily.

    AWS nests CIDR ranges inside each permission. We pull out the fields a policy
    cares about: protocol, port range, and which CIDRs are allowed. We specifically
    surface whether a rule is open to the whole internet (0.0.0.0/0 or ::/0).
    """
    normalized = []
    for rule in rules:
        protocol = rule.get("IpProtocol")
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort")

        ipv4_cidrs = [r["CidrIp"] for r in rule.get("IpRanges", [])]
        ipv6_cidrs = [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]

        open_to_world = "0.0.0.0/0" in ipv4_cidrs or "::/0" in ipv6_cidrs

        normalized.append(
            {
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "ipv4_cidrs": ipv4_cidrs,
                "ipv6_cidrs": ipv6_cidrs,
                "open_to_world": open_to_world,
            }
        )
    return normalized


def _enabled_regions(factory: AwsClientFactory) -> list[str]:
    """Return all regions enabled for this account."""
    ec2 = factory.get_client("ec2")
    response = ec2.describe_regions(AllRegions=False)
    return [r["RegionName"] for r in response["Regions"]]
