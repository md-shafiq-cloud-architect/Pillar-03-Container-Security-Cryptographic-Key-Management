# Topic: Cluster Autoscaler Tag-Scoped Least-Privilege IAM & Spot Mixed-Instance Optimizer
# Keywords/Synonyms: Cluster Autoscaler, CAS, Spot Instances, MixedInstancePolicies, Least Privilege
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [11, 12, 27]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
CAS_POLICY_NAME = "EKSClusterAutoscalerScopedPolicy"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedAutoscalingMutationOnly",
            "Effect": "Allow",
            "Action": [
                "autoscaling:SetDesiredCapacity",
                "autoscaling:TerminateInstanceInAutoScalingGroup"
            ],
            "Resource": "*",
            "Condition": {
                "StringEquals": {
                    f"aws:ResourceTag/k8s.io/cluster-autoscaler/{CLUSTER_NAME}": "owned",
                    "aws:ResourceTag/k8s.io/cluster-autoscaler/enabled": "true"
                }
            }
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_account = client.get_caller_identity().get("Account")
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_account} != {EXPECTED_ACCOUNT_ID}")
    return True

def provision_cas_scoped_policy_and_spot_check(instance_types, iam_client=None):
    verify_account_lock()
    if len(instance_types) < 3:
        raise ValueError("SPOT_DIVERSITY_VIOLATION: Require at least 3 equal-sized instance types for Spot")
    iam = iam_client or boto3.client("iam")
    try:
        resp = iam.create_policy(PolicyName=CAS_POLICY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
        return {"policy_arn": resp["Policy"]["Arn"], "spot_pool_count": len(instance_types), "scoped": True}
    except ClientError as exc:
        raise RuntimeError(f"CAS policy creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(policy_arn, iam_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    try:
        iam.delete_policy(PolicyArn=policy_arn)
        return {"status": "CAS_POLICY_DELETED", "policy_arn": policy_arn}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
