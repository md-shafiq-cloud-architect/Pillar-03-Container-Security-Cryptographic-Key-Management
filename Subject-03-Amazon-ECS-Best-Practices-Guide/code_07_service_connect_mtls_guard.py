# Topic: Native ECS Service Connect mTLS Enforcer & Retired App Mesh Blocker
# Keywords/Synonyms: Service Connect, mTLS, TLS Encryption, App Mesh Deprecation, Service Mesh
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [3, 8, 9]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceServiceConnectMTLS",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeServices",
                "ecs:DescribeTaskDefinition",
                "ecs:UpdateService"
            ],
            "Resource": "arn:aws:ecs:*:" + EXPECTED_ACCOUNT_ID + ":service/*/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_service_connect_mtls(cluster, service_name, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    svc = ecs.describe_services(cluster=cluster, services=[service_name])["services"][0]
    td = ecs.describe_task_definition(taskDefinition=svc["taskDefinition"])["taskDefinition"]
    if td.get("proxyConfiguration", {}).get("type") == "APPMESH":
        raise RuntimeError("BLOCKED: Retired AWS App Mesh detected (EOL Sept 2026). Use Service Connect.")
    sc_cfg = svc.get("serviceConnectConfiguration", {})
    if not sc_cfg.get("enabled"):
        raise ValueError(f"VIOLATION: Service Connect must be enabled on {service_name}.")
    services_list = sc_cfg.get("services", [])
    if not services_list or not any(s.get("tls") for s in services_list):
        raise ValueError(f"VIOLATION: Service Connect TLS/mTLS encryption missing on {service_name}.")
    return {"service": service_name, "serviceConnect": "ENABLED", "mTLS": "ACTIVE"}

def cleanup_resources(cluster, service_name, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    try:
        ecs.update_service(
            cluster=cluster, service=service_name, serviceConnectConfiguration={"enabled": False}
        )
        return {"service": service_name, "serviceConnect": "DISABLED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFoundException":
            return {"service": service_name, "status": "ALREADY_ABSENT"}
        raise
