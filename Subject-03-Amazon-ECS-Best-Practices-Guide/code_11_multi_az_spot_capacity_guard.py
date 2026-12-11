# Topic: Multi-AZ High Availability & Fargate/EC2 Spot Capacity Provider Strategy Guard
# Keywords/Synonyms: Multi-AZ, Capacity Provider, FARGATE_SPOT, Base Capacity, Spare Capacity
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [4, 5]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceMultiAZAndSpotMix",
            "Effect": "Allow",
            "Action": [
                "ecs:DescribeServices",
                "ecs:UpdateService",
                "ec2:DescribeSubnets"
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

def enforce_multi_az_and_capacity_mix(cluster, service_name, ecs_client=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    ec2 = ec2_client or boto3.client("ec2")
    svc = ecs.describe_services(cluster=cluster, services=[service_name])["services"][0]
    subnet_ids = svc.get("networkConfiguration", {}).get("awsvpcConfiguration", {}).get("subnets", [])
    subnets = ec2.describe_subnets(SubnetIds=subnet_ids).get("Subnets", [])
    azs = {s["AvailabilityZone"] for s in subnets}
    if len(azs) < 2:
        raise ValueError(f"VIOLATION: Service {service_name} spans only {len(azs)} AZ(s); >=2 AZs required.")
    strategy = svc.get("capacityProviderStrategy", [])
    has_on_demand_base = any(
        cp.get("capacityProvider") == "FARGATE" and cp.get("base", 0) >= 1 for cp in strategy
    )
    if not has_on_demand_base:
        ecs.update_service(
            cluster=cluster,
            service=service_name,
            capacityProviderStrategy=[
                {"capacityProvider": "FARGATE", "base": 2, "weight": 1},
                {"capacityProvider": "FARGATE_SPOT", "base": 0, "weight": 3}
            ]
        )
    return {"service": service_name, "az_count": len(azs), "base_guaranteed": True}

def cleanup_resources(cluster, service_name, ecs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecs = ecs_client or boto3.client("ecs")
    try:
        ecs.update_service(cluster=cluster, service=service_name, capacityProviderStrategy=[])
        return {"service": service_name, "strategy_status": "RESET"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFoundException":
            return {"service": service_name, "status": "ALREADY_ABSENT"}
        raise
