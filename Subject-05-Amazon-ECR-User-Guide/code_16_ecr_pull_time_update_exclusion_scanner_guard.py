# Topic: Amazon ECR Pull-Time Update Exclusions for Vulnerability Scanners
# Keywords/Synonyms: Pull-Time Update Exclusion, LastRecordedPullTime, Trivy, Snyk, Lifecycle Accuracy
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [2, 12]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SCANNER_ROLE_ARN = os.getenv("ECR_SCANNER_ROLE_ARN", "arn:aws:iam::123456789012:role/SecurityScannerRole")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageECRPullTimeUpdateExclusions",
            "Effect": "Allow",
            "Action": [
                "ecr:CreatePullTimeUpdateExclusion",
                "ecr:ListPullTimeUpdateExclusions",
                "ecr:DeletePullTimeUpdateExclusion"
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

def exclude_scanner_from_pull_time_updates(principal_arn=SCANNER_ROLE_ARN, ecr_client=None):
    verify_account_lock()
    if not principal_arn or ":role/" not in principal_arn:
        raise ValueError("EXCLUSION_ERROR: Valid IAM Role ARN required for pull-time update exclusion")
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.register_pull_time_update_exclusion(principalArn=principal_arn)
        return {"excluded_principal": resp["principalArn"], "pull_time_protected": True}
    except ClientError as exc:
        raise RuntimeError(f"Pull-time exclusion failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(principal_arn=SCANNER_ROLE_ARN, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.deregister_pull_time_update_exclusion(principalArn=principal_arn)
        return {"status": "PULL_TIME_EXCLUSION_REMOVED", "principal": principal_arn}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
