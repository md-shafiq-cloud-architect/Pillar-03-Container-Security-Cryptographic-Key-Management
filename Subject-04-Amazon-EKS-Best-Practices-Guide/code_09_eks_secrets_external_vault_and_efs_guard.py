# Topic: External Secrets Manager KMS Rotation & EFS Access Point Isolation Guard
# Keywords/Synonyms: Secrets Manager, KMS Rotation, EFS Access Point, Encryption at Rest
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [1, 7, 29]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SECRET_NAME = "eks/prod/payments-db-credentials"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageKMSSecretsAndEFSAccessPoints",
            "Effect": "Allow",
            "Action": [
                "secretsmanager:CreateSecret",
                "secretsmanager:DeleteSecret",
                "kms:EnableKeyRotation",
                "efs:CreateAccessPoint",
                "efs:DeleteAccessPoint"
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

def provision_encrypted_secret_and_efs_ap(kms_key_id, efs_id, sm_client=None, kms_client=None, efs_client=None):
    verify_account_lock()
    sm = sm_client or boto3.client("secretsmanager")
    kms = kms_client or boto3.client("kms")
    efs = efs_client or boto3.client("efs")
    try:
        kms.enable_key_rotation(KeyId=kms_key_id)
        secret = sm.create_secret(Name=SECRET_NAME, KmsKeyId=kms_key_id, SecretString='{"engine":"postgres"}')
        ap = efs.create_access_point(
            FileSystemId=efs_id,
            PosixUser={"Uid": 1000, "Gid": 1000},
            RootDirectory={"Path": "/payments-data", "CreationInfo": {"OwnerUid": 1000, "OwnerGid": 1000, "Permissions": "0750"}}
        )
        return {"secret_arn": secret["ARN"], "access_point_id": ap["AccessPointId"], "kms_rotated": True}
    except ClientError as exc:
        raise RuntimeError(f"Secret/EFS provisioning failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(access_point_id, sm_client=None, efs_client=None):
    verify_account_lock()
    sm = sm_client or boto3.client("secretsmanager")
    efs = efs_client or boto3.client("efs")
    try:
        efs.delete_access_point(AccessPointId=access_point_id)
        sm.delete_secret(SecretId=SECRET_NAME, ForceDeleteWithoutRecovery=True)
        return {"status": "SECRET_AND_EFS_AP_CLEANED", "ap_id": access_point_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
