# Topic: Fargate Ephemeral Storage KMS CMK Encryption & FireLens Log Router Guard
# Keywords/Synonyms: Fargate Ephemeral Storage, KMS CMK, FireLens, Fluent Bit, awsfirelens, Log Routing
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [1, 9, 10]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceFargateKMSAndFireLens",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeTaskDefinition",
                "ecs:DeregisterTaskDefinition",
                "kms:DescribeKey"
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

def enforce_fargate_kms_and_firelens(task_def_arn, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    eph = td.get("ephemeralStorage", {})
    if not eph.get("kmsKeyId"):
        raise ValueError("VIOLATION: Fargate ephemeralStorage must use a Customer Managed KMS Key.")
    containers = td.get("containerDefinitions", [])
    has_firelens = any(c.get("firelensConfiguration", {}).get("type") == "fluentbit" for c in containers)
    if not has_firelens:
        raise ValueError("VIOLATION: Task definition must include a Fluent Bit FireLens log router sidecar.")
    for c in containers:
        if not c.get("firelensConfiguration"):
            driver = c.get("logConfiguration", {}).get("logDriver")
            if driver not in ("awsfirelens", "awslogs"):
                raise ValueError(f"VIOLATION: Container {c['name']} uses unsupported logDriver '{driver}'.")
    return {"taskDefinition": task_def_arn, "ephemeral_kms": True, "firelens": "fluentbit"}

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
