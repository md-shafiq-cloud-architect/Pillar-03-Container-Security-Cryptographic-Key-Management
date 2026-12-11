# Topic: ECS Service Application Auto Scaling Target Tracking & Headroom Guard
# Keywords/Synonyms: Application Auto Scaling, Target Tracking, Headroom, CPU Utilization, Capacity
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [4, 7]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceECSAutoScalingHeadroom",
            "Effect": "Allow",
            "Action": [
                "application-autoscaling:RegisterScalableTarget",
                "application-autoscaling:PutScalingPolicy",
                "application-autoscaling:DeleteScalingPolicy",
                "application-autoscaling:DeregisterScalableTarget"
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

def configure_safe_autoscaling(cluster, service_name, min_cap=2, max_cap=20, target_cpu=70.0, aas_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if target_cpu > 80.0 or min_cap < 2:
        raise ValueError("VIOLATION: Maintain >=2 tasks for HA and <=80% CPU target for headroom.")
    aas = aas_client or boto3.client("application-autoscaling")
    resource_id = f"service/{cluster}/{service_name}"
    aas.register_scalable_target(
        ServiceNamespace="ecs",
        ResourceId=resource_id,
        ScalableDimension="ecs:service:DesiredCount",
        MinCapacity=min_cap,
        MaxCapacity=max_cap
    )
    policy_name = f"{service_name}-cpu-headroom-policy"
    aas.put_scaling_policy(
        PolicyName=policy_name,
        ServiceNamespace="ecs",
        ResourceId=resource_id,
        ScalableDimension="ecs:service:DesiredCount",
        PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": target_cpu,
            "PredefinedMetricSpecification": {"PredefinedMetricType": "ECSServiceAverageCPUUtilization"},
            "ScaleOutCooldown": 60,
            "ScaleInCooldown": 180
        }
    )
    return {"resource_id": resource_id, "target_cpu": target_cpu, "min_capacity": min_cap}

def cleanup_resources(cluster, service_name, aas_client=None, sts_client=None):
    verify_account_lock(sts_client)
    aas = aas_client or boto3.client("application-autoscaling")
    resource_id = f"service/{cluster}/{service_name}"
    policy_name = f"{service_name}-cpu-headroom-policy"
    try:
        aas.delete_scaling_policy(
            PolicyName=policy_name, ServiceNamespace="ecs", ResourceId=resource_id, ScalableDimension="ecs:service:DesiredCount"
        )
        aas.deregister_scalable_target(
            ServiceNamespace="ecs", ResourceId=resource_id, ScalableDimension="ecs:service:DesiredCount"
        )
        return {"resource_id": resource_id, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ObjectNotFoundException":
            return {"resource_id": resource_id, "status": "ALREADY_ABSENT"}
        raise
