# Topic: Dynamic Secrets Manager Injection & Zero Plaintext Env Vars Guard
# Keywords/Synonyms: Secrets Manager, Parameter Store, Zero Plaintext, Dynamic Rotation, Credential Leak
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [8, 9]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SENSITIVE_KEYS = ("PASSWORD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditSecretsAndPlaintextEnv",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeTaskDefinition",
                "ecs:DeregisterTaskDefinition",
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

def audit_secrets_and_env_vars(task_def_arn, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    for c in td.get("containerDefinitions", []):
        for env in c.get("environment", []):
            key_upper = env.get("name", "").upper()
            if any(s in key_upper for s in SENSITIVE_KEYS):
                raise PermissionError(f"BLOCKED: Plaintext secret key {env['name']} found in environment.")
        for sec in c.get("secrets", []):
            val_from = sec.get("valueFrom", "")
            if ":secretsmanager:" not in val_from and ":ssm:" not in val_from:
                raise ValueError(f"VIOLATION: Secret {sec['name']} must reference Secrets Manager or SSM.")
    return {"taskDefinition": task_def_arn, "plaintext_leaks": 0, "status": "ENCRYPTED_SECRETS"}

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
