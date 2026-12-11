# Topic: ECS Task CPU/Memory Hard Limits & SIGTERM StopTimeout Enforcer
# Keywords/Synonyms: CPU Limit, Memory Limit, OOM Prevention, SIGTERM, StopTimeout, Graceful Shutdown
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [1, 4, 6, 10]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateTaskLimitsAndSigterm",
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

def validate_container_limits_and_sigterm(task_def_arn, max_stop_timeout=30, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    containers = td.get("containerDefinitions", [])
    for c in containers:
        if not c.get("memory") and not c.get("memoryReservation"):
            raise ValueError(f"VIOLATION: Container {c['name']} lacks memory hard/soft limit.")
        if not c.get("cpu"):
            raise ValueError(f"VIOLATION: Container {c['name']} lacks explicit CPU unit allocation.")
        stop_to = c.get("stopTimeout", 30)
        if stop_to > max_stop_timeout or stop_to < 2:
            raise ValueError(f"VIOLATION: stopTimeout {stop_to}s outside safe SIGTERM window (2-{max_stop_timeout}s).")
    return {"taskDefinition": task_def_arn, "containers_verified": len(containers), "status": "BOUNDED"}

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
