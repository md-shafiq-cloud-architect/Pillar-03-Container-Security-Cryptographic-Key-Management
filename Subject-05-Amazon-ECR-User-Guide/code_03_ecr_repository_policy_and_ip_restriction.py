# Topic: Amazon ECR Private Repository Policy & Corporate IP Allowlist Guard
# Keywords/Synonyms: ECR, Repository Policy, SourceIp, IPv6 CIDR, Least Privilege Pull
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [2, 3, 12]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REPO_NAME = os.getenv("ECR_REPO_NAME", "prod/core-payment-api")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageECRRepositoryResourcePolicy",
            "Effect": "Allow",
            "Action": [
                "ecr:SetRepositoryPolicy",
                "ecr:GetRepositoryPolicy",
                "ecr:DeleteRepositoryPolicy"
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

def enforce_repo_ip_restriction(allowed_cidrs, pull_role_arn, ecr_client=None):
    verify_account_lock()
    if not allowed_cidrs or "0.0.0.0/0" in allowed_cidrs:
        raise ValueError("IP_POLICY_VIOLATION: Wildcard 0.0.0.0/0 or empty CIDR list forbidden")
    ecr = ecr_client or boto3.client("ecr")
    repo_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowScopedPull",
                "Effect": "Allow",
                "Principal": {"AWS": pull_role_arn},
                "Action": ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
            },
            {
                "Sid": "DenyUnapprovedNetworks",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "ecr:*",
                "Condition": {"NotIpAddress": {"aws:SourceIp": allowed_cidrs}}
            }
        ]
    }
    try:
        ecr.set_repository_policy(repositoryName=REPO_NAME, policyText=json.dumps(repo_policy))
        return {"repository": REPO_NAME, "allowed_cidrs": allowed_cidrs, "ip_locked": True}
    except ClientError as exc:
        raise RuntimeError(f"Repository policy enforcement failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_repository_policy(repositoryName=REPO_NAME)
        return {"status": "REPOSITORY_POLICY_DELETED", "repository": REPO_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
