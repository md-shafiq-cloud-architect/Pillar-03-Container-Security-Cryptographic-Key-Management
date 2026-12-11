# Topic: FSx for Windows File Server SMB Encryption & Secrets Manager Credential Binder
# Keywords/Synonyms: FSx Windows, SMB Encryption, Windows ACL, Secrets Manager, Active Directory
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [6]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateFSxWindowsStorage",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeTaskDefinition",
                "fsx:DescribeFileSystems",
                "secretsmanager:DescribeSecret"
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

def validate_fsx_windows_volume(task_def_arn, ecs_client=None, fsx_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    fsx = fsx_client or boto3.client("fsx")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    checked = 0
    for vol in td.get("volumes", []):
        fsx_cfg = vol.get("fsxWindowsFileServerVolumeConfiguration")
        if fsx_cfg:
            cred_arn = fsx_cfg.get("authorizationConfig", {}).get("credentialsParameter", "")
            if ":secretsmanager:" not in cred_arn:
                raise ValueError(f"VIOLATION: FSx volume {vol['name']} must bind credentials via Secrets Manager.")
            fs = fsx.describe_file_systems(FileSystemIds=[fsx_cfg["fileSystemId"]])["FileSystems"][0]
            if not fs.get("KmsKeyId"):
                raise ValueError(f"VIOLATION: FSx file system {fsx_cfg['fileSystemId']} lacks KMS encryption.")
            checked += 1
    return {"taskDefinition": task_def_arn, "verified_fsx_volumes": checked, "status": "SECURE_SMB"}

def cleanup_resources(task_def_arn, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    try:
        ecs.deregister_task_definition(taskDefinition=task_def_arn)
        return {"deregistered": task_def_arn, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClientException":
            return {"deregistered": task_def_arn, "status": "ALREADY_INACTIVE"}
        raise
