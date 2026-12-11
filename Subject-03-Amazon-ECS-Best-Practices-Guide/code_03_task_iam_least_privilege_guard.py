# Topic: ECS Task Definition Least-Privilege IAM Role & Single-Purpose Auditor
# Keywords/Synonyms: Task Role, Execution Role, IAM Least Privilege, Wildcard Blocker, Task Family
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [1, 8]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditECSTaskRoles",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeTaskDefinition",
                "ecs:DeregisterTaskDefinition",
                "iam:GetRole",
                "iam:ListAttachedRolePolicies"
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

def audit_task_definition_iam(task_def_arn, ecs_client=None, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    iam = iam_client or boto3.client("iam")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    task_role_arn = td.get("taskRoleArn", "")
    exec_role_arn = td.get("executionRoleArn", "")
    if not task_role_arn or not exec_role_arn:
        raise ValueError("VIOLATION: Both taskRoleArn and executionRoleArn are mandatory.")
    if task_role_arn == exec_role_arn:
        raise ValueError("VIOLATION: Task role and Execution role must be separate.")
    role_name = task_role_arn.split("/")[-1]
    attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
    for pol in attached:
        if "AdministratorAccess" in pol["PolicyName"]:
            raise PermissionError(f"BLOCKED: Admin policy attached to task role {role_name}")
    return {"taskDefinition": task_def_arn, "taskRole": role_name, "status": "COMPLIANT"}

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
