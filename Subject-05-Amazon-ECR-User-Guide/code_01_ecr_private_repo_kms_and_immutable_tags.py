# Topic: Amazon ECR Private Repository KMS Encryption & Immutable Image Tags
# Keywords/Synonyms: ECR, Private Repository, KMS Encryption, Immutable Tags, Tag Mutability
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 3, 5, 14]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REPO_NAME = os.getenv("ECR_REPO_NAME", "prod/core-payment-api")
KMS_KEY_ARN = os.getenv("ECR_KMS_KEY_ARN", "arn:aws:kms:us-east-1:123456789012:key/1234abcd")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateHardenedPrivateECRRepository",
            "Effect": "Allow",
            "Action": [
                "ecr:CreateRepository",
                "ecr:PutImageTagMutability",
                "ecr:DescribeRepositories",
                "ecr:DeleteRepository",
                "kms:CreateGrant",
                "kms:DescribeKey"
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

def provision_hardened_ecr_repo(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.create_repository(
            repositoryName=REPO_NAME,
            imageTagMutability="IMMUTABLE",
            imageScanningConfiguration={"scanOnPush": True},
            encryptionConfiguration={"encryptionType": "KMS", "kmsKey": KMS_KEY_ARN},
            tags=[{"Key": "Environment", "Value": "prod"}, {"Key": "Owner", "Value": "SecurityArch"}]
        )
        return {"repository_uri": resp["repository"]["repositoryUri"], "immutable": True, "kms": True}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryAlreadyExistsException":
            ecr.put_image_tag_mutability(repositoryName=REPO_NAME, imageTagMutability="IMMUTABLE")
            return {"repository": REPO_NAME, "status": "HARDENED_EXISTING"}
        raise RuntimeError(f"ECR repo creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_repository(repositoryName=REPO_NAME, force=True)
        return {"status": "ECR_REPOSITORY_DELETED", "repository": REPO_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
