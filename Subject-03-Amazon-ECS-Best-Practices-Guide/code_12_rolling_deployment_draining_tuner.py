# Topic: Zero-Downtime ECS Rolling Deployment & ALB Connection Draining Tuner
# Keywords/Synonyms: Rolling Deployment, minimumHealthyPercent, maximumPercent, Deregistration Delay, Circuit Breaker
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [6, 7]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TuneDeploymentAndDraining",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeServices",
                "ecs:UpdateService",
                "elasticloadbalancing:ModifyTargetGroupAttributes"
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

def tune_rolling_deployment_and_draining(cluster, service_name, tg_arn, drain_sec=15, ecs_client=None, elbv2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    elbv2 = elbv2_client or boto3.client("elbv2")
    ecs.update_service(
        cluster=cluster,
        service=service_name,
        deploymentConfiguration={
            "minimumHealthyPercent": 100,
            "maximumPercent": 200,
            "deploymentCircuitBreaker": {"enable": True, "rollback": True}
        }
    )
    elbv2.modify_target_group_attributes(
        TargetGroupArn=tg_arn,
        Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": str(drain_sec)}]
    )
    return {"service": service_name, "circuit_breaker": "ROLLBACK_ENABLED", "drain_seconds": drain_sec}

def cleanup_resources(tg_arn, elbv2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    elbv2 = elbv2_client or boto3.client("elbv2")
    try:
        elbv2.modify_target_group_attributes(
            TargetGroupArn=tg_arn,
            Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "300"}]
        )
        return {"target_group": tg_arn, "drain_seconds": "RESTORED_300"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TargetGroupNotFound":
            return {"target_group": tg_arn, "status": "ALREADY_ABSENT"}
        raise
