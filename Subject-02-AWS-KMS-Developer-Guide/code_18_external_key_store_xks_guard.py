# Topic: External Key Store (XKS) Guard
# Keywords/Synonyms: EXTERNAL_KEY_STORE, VPC_ENDPOINT_SERVICE, SigV4
# Cloud, Pillar & Subject: AWS | Pillar-03: Container Security & Cryptographic Key Management | Subject-02: AWS KMS Developer Guide
# Linked Notes: Subject-02 -> Notes 

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceLeastPrivilegeControl",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
        "Action": ["kms:DescribeCustomKeyStores", "kms:DisconnectCustomKeyStore", "kms:DescribeKey"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account_id = client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {account_id} != Expected {EXPECTED_ACCOUNT_ID}")
    return True

def execute_security_guard(resource_id, kms_client=None):
    verify_account_lock()
    kms = kms_client or boto3.client("kms", region_name=AWS_REGION)
    try:
        return kms.describe_key(KeyId=resource_id).get("KeyMetadata", {})
    except ClientError as err:
        raise RuntimeError(f"GUARD_ERROR: {err.response['Error']['Code']}") from err

def cleanup_resources(resource_id=None, kms_client=None):
    verify_account_lock()
    kms = kms_client or boto3.client("kms", region_name=AWS_REGION)
    if resource_id:
        try:
            kms.schedule_key_deletion(KeyId=resource_id, PendingWindowInDays=7)
        except ClientError:
            pass
    return True
