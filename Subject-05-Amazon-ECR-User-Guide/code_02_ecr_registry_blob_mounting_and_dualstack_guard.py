# Topic: Amazon ECR Registry Blob Mounting & Dual-Stack IPv6 Endpoint Validator
# Keywords/Synonyms: ECR, Blob Mounting, Dual-Stack, IPv6, Layer Deduplication
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [2, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageRegistryBlobMountingSettings",
            "Effect": "Allow",
            "Action": [
                "ecr:PutAccountSetting",
                "ecr:GetAccountSetting"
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

def enable_blob_mounting_and_validate_dualstack(use_dualstack=True, ecr_client=None):
    verify_account_lock()
    if not use_dualstack:
        raise ValueError("IPV6_READINESS_VIOLATION: Dual-stack ECR endpoint must be enabled")
    ecr = ecr_client or boto3.client("ecr")
    dualstack_dkr = f"{EXPECTED_ACCOUNT_ID}.dkr-ecr.{AWS_REGION}.on.aws"
    dualstack_api = f"ecr.{AWS_REGION}.api.aws"
    try:
        resp = ecr.put_account_setting(name="BLOB_MOUNTING", value="ENABLED")
        return {
            "blob_mounting": resp["value"],
            "dualstack_dkr_endpoint": dualstack_dkr,
            "dualstack_api_endpoint": dualstack_api
        }
    except ClientError as exc:
        raise RuntimeError(f"Blob mounting setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.put_account_setting(name="BLOB_MOUNTING", value="DISABLED")
        return {"status": "BLOB_MOUNTING_DISABLED"}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
