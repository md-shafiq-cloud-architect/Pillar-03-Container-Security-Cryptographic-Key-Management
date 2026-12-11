# Topic: Amazon ECR Archival Storage Class Transition & Standard Restore Guard
# Keywords/Synonyms: ECR Archive, Archival Storage Class, 90-Day Retention, Image Restore
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [5, 11, 16]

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
            "Sid": "ManageECRImageStorageClassTransition",
            "Effect": "Allow",
            "Action": [
                "ecr:UpdateImageStorageClass",
                "ecr:DescribeImages"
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

def transition_image_storage_class(image_digest, target_class="ARCHIVE", days_stored=95, ecr_client=None):
    verify_account_lock()
    if target_class not in {"ARCHIVE", "STANDARD"}:
        raise ValueError("STORAGE_CLASS_ERROR: target_class must be ARCHIVE or STANDARD")
    if target_class == "STANDARD" and days_stored < 90:
        raise ValueError("ARCHIVE_BILLING_GUARD: Archival images incur minimum 90-day retention billing")
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.update_image_storage_class(
            repositoryName=REPO_NAME,
            imageId={"imageDigest": image_digest},
            targetStorageClass=target_class
        )
        return {"repository": REPO_NAME, "digest": image_digest, "storage_class": resp["imageStorageClass"]}
    except ClientError as exc:
        raise RuntimeError(f"Storage class transition failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(image_digest, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.update_image_storage_class(
            repositoryName=REPO_NAME,
            imageId={"imageDigest": image_digest},
            targetStorageClass="STANDARD"
        )
        return {"status": "RESTORED_TO_STANDARD", "digest": image_digest}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
