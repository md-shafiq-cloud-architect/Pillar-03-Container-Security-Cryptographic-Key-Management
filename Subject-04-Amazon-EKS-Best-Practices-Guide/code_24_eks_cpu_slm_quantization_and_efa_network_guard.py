# Topic: CPU SLM Quantization Thread Pinning & Single-AZ EFA Multi-Node GPU Guard
# Keywords/Synonyms: CPU Inference, SLM Quantization, OMP_NUM_THREADS, EFA, Placement Group
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [38, 39]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
PLACEMENT_GROUP_NAME = "eks-efa-single-az-cluster-pg"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageEFAPlacementGroupForDistributedAI",
            "Effect": "Allow",
            "Action": [
                "ec2:CreatePlacementGroup",
                "ec2:DeletePlacementGroup"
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

def enforce_slm_and_efa_guard(workload_cfg, ec2_client=None):
    verify_account_lock()
    if workload_cfg.get("cpuRequestCores") and workload_cfg.get("ompNumThreads") != workload_cfg.get("cpuRequestCores"):
        raise ValueError("CPU_THRASHING_RISK: Set OMP_NUM_THREADS equal to pod CPU request cores")
    if workload_cfg.get("useEFA") and (len(workload_cfg.get("availabilityZones", [])) != 1 or workload_cfg.get("useSpot")):
        raise ValueError("EFA_VIOLATION: EFA workloads must stay in a single AZ and avoid Spot co-location")
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.create_placement_group(GroupName=PLACEMENT_GROUP_NAME, Strategy="cluster")
        return {"placement_group": PLACEMENT_GROUP_NAME, "single_az_efa": True, "threads_pinned": True}
    except ClientError as exc:
        raise RuntimeError(f"EFA placement group setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_placement_group(GroupName=PLACEMENT_GROUP_NAME)
        return {"status": "EFA_PLACEMENT_GROUP_DELETED", "group": PLACEMENT_GROUP_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
