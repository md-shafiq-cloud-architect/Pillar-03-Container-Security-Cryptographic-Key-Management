# Topic: Amazon ECR Automated Repository Creation Template Enforcer
# Keywords/Synonyms: Repository Creation Template, CREATE_ON_PUSH, REPLICATION, KMS, Immutable
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 3, 7, 10]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
TEMPLATE_PREFIX = "prod"
KMS_KEY_ARN = os.getenv("ECR_KMS_KEY_ARN", "arn:aws:kms:us-east-1:123456789012:key/1234abcd")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageECRRepositoryCreationTemplates",
            "Effect": "Allow",
            "Action": [
                "ecr:CreateRepositoryCreationTemplate",
                "ecr:UpdateRepositoryCreationTemplate",
                "ecr:DeleteRepositoryCreationTemplate",
                "iam:PassRole"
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

def deploy_repo_creation_template(custom_role_arn, ecr_client=None):
    verify_account_lock()
    if not custom_role_arn or ":role/" not in custom_role_arn:
        raise ValueError("TEMPLATE_ROLE_ERROR: IAM role ARN required when applying KMS/Tags in template")
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.create_repository_creation_template(
            prefix=TEMPLATE_PREFIX,
            description="Auto-harden prod repos on push, replication, and PTC",
            encryptionConfiguration={"encryptionType": "KMS", "kmsKey": KMS_KEY_ARN},
            imageTagMutability="IMMUTABLE",
            appliedFor=["CREATE_ON_PUSH", "REPLICATION", "PULL_THROUGH_CACHE"],
            customRoleArn=custom_role_arn,
            resourceTags=[{"Key": "ManagedByTemplate", "Value": "true"}]
        )
        return {"prefix": resp["repositoryCreationTemplate"]["prefix"], "immutable": True, "kms": True}
    except ClientError as exc:
        raise RuntimeError(f"Creation template failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_repository_creation_template(prefix=TEMPLATE_PREFIX)
        return {"status": "CREATION_TEMPLATE_DELETED", "prefix": TEMPLATE_PREFIX}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
