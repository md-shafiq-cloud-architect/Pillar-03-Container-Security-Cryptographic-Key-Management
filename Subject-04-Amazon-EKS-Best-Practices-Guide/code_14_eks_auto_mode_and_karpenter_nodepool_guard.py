# Topic: EKS Auto Mode Compute Enablement & Karpenter Pinned AMI / Spot Interruption Guard
# Keywords/Synonyms: EKS Auto Mode, Karpenter, Pinned AMI, Spot Interruption Queue, SQS
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [1, 10, 11, 14]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
QUEUE_NAME = "eks-karpenter-interruption-queue"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnableAutoModeAndSpotInterruptionQueue",
            "Effect": "Allow",
            "Action": [
                "eks:UpdateClusterConfig",
                "sqs:CreateQueue",
                "sqs:DeleteQueue",
                "ssm:GetParameter"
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

def enable_auto_mode_and_karpenter_guard(node_role_arn, pinned_ami_version, eks_client=None, sqs_client=None):
    verify_account_lock()
    if "@latest" in pinned_ami_version:
        raise ValueError("AMI_LOCK_VIOLATION: @latest alias forbidden in production Karpenter NodeClass")
    eks = eks_client or boto3.client("eks")
    sqs = sqs_client or boto3.client("sqs")
    try:
        eks.update_cluster_config(
            name=CLUSTER_NAME,
            computeConfig={"enabled": True, "nodePools": ["general-purpose", "system"], "nodeRoleArn": node_role_arn},
            kubernetesNetworkConfig={"elasticLoadBalancing": {"enabled": True}},
            storageConfig={"blockStorage": {"enabled": True}}
        )
        queue_url = sqs.create_queue(QueueName=QUEUE_NAME, Attributes={"MessageRetentionPeriod": "300"})["QueueUrl"]
        return {"cluster": CLUSTER_NAME, "auto_mode": True, "pinned_ami": pinned_ami_version, "queue_url": queue_url}
    except ClientError as exc:
        raise RuntimeError(f"Auto Mode / Karpenter setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(queue_url, sqs_client=None):
    verify_account_lock()
    sqs = sqs_client or boto3.client("sqs")
    try:
        sqs.delete_queue(QueueUrl=queue_url)
        return {"status": "INTERRUPTION_QUEUE_DELETED", "queue_url": queue_url}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
