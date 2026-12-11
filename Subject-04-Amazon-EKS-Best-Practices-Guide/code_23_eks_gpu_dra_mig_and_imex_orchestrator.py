# Topic: GPU Dynamic Resource Allocation (DRA), MIG Slicing & Blackwell IMEX Orchestrator
# Keywords/Synonyms: GPU DRA, Multi-Instance GPU, MIG, Blackwell G7e, IMEX, Capacity Blocks
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [34, 35, 36, 37, 38]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
DRA_CONFIG_PARAM = "/eks/aiml/gpu-dra-mig-imex-profile"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateGPUReservationsAndPublishDRAConfig",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeCapacityReservations",
                "ssm:PutParameter",
                "ssm:DeleteParameter"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_account = client.get_caller_identity().get("Account")
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_account} != {EXPECTED_ACCOUNT_ID}")
    return True

def validate_and_publish_gpu_dra_spec(gpu_spec, ec2_client=None, ssm_client=None):
    verify_account_lock()
    if gpu_spec.get("sharingStrategy") not in {"TimeSlicing", "MPS", "MIG", "IMEX"}:
        raise ValueError("DRA_STRATEGY_ERROR: Strategy must be TimeSlicing, MPS, MIG, or IMEX")
    if gpu_spec.get("instanceFamily") in {"p5", "p6-b200", "p6e-gb200"} and not gpu_spec.get("capacityBlockId"):
        raise ValueError("GPU_CAPACITY_RISK: P5/P6 Blackwell instances require ML Capacity Block reservation")
    ec2 = ec2_client or boto3.client("ec2")
    ssm = ssm_client or boto3.client("ssm")
    try:
        if gpu_spec.get("capacityBlockId"):
            ec2.describe_capacity_reservations(CapacityReservationIds=[gpu_spec["capacityBlockId"]])
        ssm.put_parameter(Name=DRA_CONFIG_PARAM, Value=json.dumps(gpu_spec), Type="String", Overwrite=True)
        return {"strategy": gpu_spec["sharingStrategy"], "dra_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"GPU DRA validation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    try:
        ssm.delete_parameter(Name=DRA_CONFIG_PARAM)
        return {"status": "DRA_CONFIG_DELETED", "param": DRA_CONFIG_PARAM}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
