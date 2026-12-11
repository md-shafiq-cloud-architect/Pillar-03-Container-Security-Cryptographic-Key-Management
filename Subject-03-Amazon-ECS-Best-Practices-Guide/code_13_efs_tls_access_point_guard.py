# Topic: Amazon EFS Encryption-in-Transit (TLS) & POSIX Access Point Enforcer
# Keywords/Synonyms: Amazon EFS, TransitEncryption, Access Point, POSIX UID, Persistent Storage
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [5]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceEFSTLSAndAccessPoints",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeTaskDefinition",
                "efs:DescribeFileSystems",
                "efs:DescribeAccessPoints",
                "efs:DeleteAccessPoint"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def validate_efs_volume_security(task_def_arn, ecs_client=None, efs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    efs = efs_client or boto3.client("efs")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    verified_vols = 0
    for vol in td.get("volumes", []):
        efs_cfg = vol.get("efsVolumeConfiguration")
        if efs_cfg:
            if efs_cfg.get("transitEncryption") != "ENABLED":
                raise ValueError(f"VIOLATION: EFS volume {vol['name']} must enable transitEncryption.")
            auth_cfg = efs_cfg.get("authorizationConfig", {})
            if auth_cfg.get("iam") != "ENABLED" or not auth_cfg.get("accessPointId"):
                raise ValueError(f"VIOLATION: EFS volume {vol['name']} requires IAM auth and Access Point.")
            fs = efs.describe_file_systems(FileSystemId=efs_cfg["fileSystemId"])["FileSystems"][0]
            if not fs.get("Encrypted"):
                raise ValueError(f"VIOLATION: Underlying EFS {efs_cfg['fileSystemId']} lacks KMS encryption.")
            verified_vols += 1
    return {"taskDefinition": task_def_arn, "verified_efs_volumes": verified_vols, "status": "HARDENED"}

def cleanup_resources(access_point_id, efs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    efs = efs_client or boto3.client("efs")
    try:
        efs.delete_access_point(AccessPointId=access_point_id)
        return {"deleted_access_point": access_point_id, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessPointNotFound":
            return {"deleted_access_point": access_point_id, "status": "ALREADY_ABSENT"}
        raise
