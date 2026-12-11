# Topic: Tag-Based ABAC Access Control for Amazon ECR Repositories
# Keywords/Synonyms: ABAC, aws:RequestTag, ecr:ResourceTag, Tag-Based Access Control, IAM Policy
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [3, 4, 13]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ABAC_POLICY_NAME = "ECRDevOnlyTagBasedABACPolicy"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RequireDevRequestTagOnRepoCreate",
            "Effect": "Allow",
            "Action": ["ecr:CreateRepository", "ecr:TagResource"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:RequestTag/environment": "dev"}}
        },
        {
            "Sid": "DenyProdRepositoryPullForDevRole",
            "Effect": "Deny",
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            "Resource": "*",
            "Condition": {"StringEquals": {"ecr:ResourceTag/environment": "prod"}}
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_account = client.get_caller_identity().get("Account")
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_account} != {EXPECTED_ACCOUNT_ID}")
    return True

def deploy_ecr_abac_policy(iam_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    try:
        resp = iam.create_policy(
            PolicyName=ABAC_POLICY_NAME,
            PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY),
            Description="Enforce dev request tags and block prod ECR pulls"
        )
        return {"policy_arn": resp["Policy"]["Arn"], "abac_enforced": True}
    except ClientError as exc:
        raise RuntimeError(f"ABAC policy creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(policy_arn, iam_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    try:
        iam.delete_policy(PolicyArn=policy_arn)
        return {"status": "ABAC_POLICY_DELETED", "policy_arn": policy_arn}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
