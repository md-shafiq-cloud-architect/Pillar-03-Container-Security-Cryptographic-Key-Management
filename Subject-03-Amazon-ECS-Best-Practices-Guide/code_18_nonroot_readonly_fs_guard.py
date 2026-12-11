# Topic: Container Non-Root User & Read-Only Root Filesystem Hardening Guard
# Keywords/Synonyms: Non-Root User, readonlyRootFilesystem, UID 1000, Container Hardening, CIS Benchmark
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [10]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceNonRootAndReadOnlyFS",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeTaskDefinition",
                "ecs:DeregisterTaskDefinition"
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

def enforce_nonroot_and_readonly_fs(task_def_arn, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    for c in td.get("containerDefinitions", []):
        user_val = str(c.get("user", "")).strip()
        if not user_val or user_val in ("0", "root", "0:0"):
            raise PermissionError(f"BLOCKED: Container {c['name']} runs as root (user='{user_val}').")
        if not c.get("readonlyRootFilesystem"):
            raise ValueError(f"VIOLATION: Container {c['name']} must enable readonlyRootFilesystem.")
    return {"taskDefinition": task_def_arn, "non_root": True, "readonly_fs": True}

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
