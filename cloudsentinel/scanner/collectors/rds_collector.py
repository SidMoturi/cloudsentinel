"""RDS instance collector.

Pulls every RDS database instance across all regions. The misconfigurations that
matter for databases: public accessibility (a database should almost never be
reachable from the internet), missing encryption at rest, and disabled automated
backups. A public, unencrypted production database is a worst-case finding.

RDS is regional, so we iterate enabled regions.
"""

from __future__ import annotations

from cloudsentinel.scanner.aws_client import AwsClientFactory
from cloudsentinel.scanner.models import Resource, normalize_tags
from cloudsentinel.scanner.reading import collect_by_region


def collect_instances(factory: AwsClientFactory, errors: dict[str, str]) -> list[Resource]:
    """Return one Resource per RDS database instance across all enabled regions."""
    account_id = factory.account_id()

    def collect_region(region: str) -> list[Resource]:
        resources: list[Resource] = []
        rds = factory.get_client("rds", region=region)
        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page["DBInstances"]:
                security_group_ids = [
                    sg["VpcSecurityGroupId"] for sg in db.get("VpcSecurityGroups", [])
                ]

                resources.append(
                    Resource(
                        resource_id=db["DBInstanceArn"],
                        resource_type="aws.rds.instance",
                        account_id=account_id,
                        region=region,
                        name=db["DBInstanceIdentifier"],
                        tags=normalize_tags(db.get("TagList")),
                        relationships=security_group_ids,
                        configuration={
                            "engine": db.get("Engine"),
                            "engine_version": db.get("EngineVersion"),
                            "instance_class": db.get("DBInstanceClass"),
                            "status": db.get("DBInstanceStatus"),
                            "publicly_accessible": db.get("PubliclyAccessible", False),
                            "storage_encrypted": db.get("StorageEncrypted", False),
                            "backup_retention_days": db.get("BackupRetentionPeriod", 0),
                            "multi_az": db.get("MultiAZ", False),
                            "security_group_ids": security_group_ids,
                            "deletion_protection": db.get("DeletionProtection", False),
                        },
                    )
                )
        return resources

    return collect_by_region(factory, errors, "RDS databases", collect_region)
