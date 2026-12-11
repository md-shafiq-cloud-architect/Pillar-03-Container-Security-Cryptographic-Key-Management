# Topic: Privileged Container Blocker & Linux Kernel Capabilities Dropper
# Keywords/Synonyms: Privileged Mode, Linux Capabilities, DROP ALL, Kernel Hardening, CIS ECS
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [9, 10]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLinuxCapabilitiesHardening",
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

def enforce_kernel_capabilities_drop(task_def_arn, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    for c in td.get("containerDefinitions", []):
        if c.get("privileged") is True:
            raise PermissionError(f"BLOCKED: Privileged mode forbidden on container {c['name']}.")
        linux_params = c.get("linuxParameters", {})
        caps = linux_params.get("capabilities", {})
        dropped = [cap.upper() for cap in caps.get("drop", [])]
        if "ALL" not in dropped:
            raise ValueError(f"VIOLATION: Container {c['name']} must drop ALL Linux capabilities.")
        added = [cap.upper() for cap in caps.get("add", [])]
        forbidden = {"SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "DAC_OVERRIDE"} & set(added)
        if forbidden:
            raise PermissionError(f"BLOCKED: Dangerous capabilities {sorted(forbidden)} added to {c['name']}.")
    return {"taskDefinition": task_def_arn, "privileged": False, "capabilities_dropped": "ALL"}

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
