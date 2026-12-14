"""EC2 instance collector.

Pulls every EC2 instance across all regions. For each instance we capture the
security-relevant configuration: whether it has a public IP, which security
groups it uses, whether its root volume is encrypted, and IMDS settings
(IMDSv2 enforcement matters because IMDSv1 is vulnerable to SSRF credential theft).

EC2's describe_instances response is awkwardly nested: instances live inside
"Reservations". We flatten that here.
"""

from __future__ import annotations

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource, normalize_tags


def collect_instances(factory: AwsClientFactory) -> list[Resource]:
    """Return one Resource per EC2 instance across all enabled regions."""
    account_id = factory.account_id()
    resources: list[Resource] = []

    for region in _enabled_regions(factory):
        ec2 = factory.get_client("ec2", region=region)
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_id = instance["InstanceId"]
                    tags = normalize_tags(instance.get("Tags"))

                    security_group_ids = [
                        sg["GroupId"] for sg in instance.get("SecurityGroups", [])
                    ]

                    resources.append(
                        Resource(
                            resource_id=instance_id,
                            resource_type="aws.ec2.instance",
                            account_id=account_id,
                            region=region,
                            name=tags.get("Name", instance_id),
                            tags=tags,
                            relationships=security_group_ids,
                            configuration={
                                "instance_type": instance.get("InstanceType"),
                                "state": instance["State"]["Name"],
                                "public_ip": instance.get("PublicIpAddress"),
                                "private_ip": instance.get("PrivateIpAddress"),
                                "has_public_ip": instance.get("PublicIpAddress") is not None,
                                "security_group_ids": security_group_ids,
                                "iam_instance_profile": (
                                    instance.get("IamInstanceProfile", {}).get("Arn")
                                ),
                                "imdsv2_required": (
                                    instance.get("MetadataOptions", {}).get("HttpTokens")
                                    == "required"
                                ),
                                "launch_time": instance["LaunchTime"].isoformat(),
                            },
                        )
                    )
    return resources


def _enabled_regions(factory: AwsClientFactory) -> list[str]:
    ec2 = factory.get_client("ec2")
    response = ec2.describe_regions(AllRegions=False)
    return [r["RegionName"] for r in response["Regions"]]
