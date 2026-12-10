# Topic: CloudHSM Backup Retention Policy & Never-Expires Lock
# Keywords/Synonyms: ModifyBackupAttributes, NeverExpires, BackupRetentionPolicy, EPK, PBK
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [19, 20, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MIN_RETENTION_DAYS = 7
MAX_RETENTION_DAYS = 379

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMBackupGovernance",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:DescribeBackups",
                "cloudhsm:ModifyBackupAttributes",
                "cloudhsm:ModifyCluster"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {account_id}")
    return account_id

def enforce_backup_retention_and_lock(cluster_id, retention_days=90, golden_backup_id=None, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not (MIN_RETENTION_DAYS <= retention_days <= MAX_RETENTION_DAYS):
        raise ValueError(f"Backup retention must be {MIN_RETENTION_DAYS}-{MAX_RETENTION_DAYS} days")
    client = hsm_client or boto3.client("cloudhsmv2")
    client.modify_cluster(ClusterId=cluster_id, BackupRetentionPolicy={"Type": "DAYS", "Value": retention_days})
    locked_backup = None
    if golden_backup_id:
        resp = client.modify_backup_attributes(BackupId=golden_backup_id, NeverExpires=True)
        locked_backup = resp["Backup"]["BackupId"]
    return {"cluster_id": cluster_id, "retention_days": retention_days, "never_expires_backup": locked_backup}

def cleanup_resources(golden_backup_id=None, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    if golden_backup_id:
        try:
            client.modify_backup_attributes(BackupId=golden_backup_id, NeverExpires=False)
        except ClientError:
            pass
    return {"status": "unlocked_backup_retention", "backup_id": golden_backup_id}

if __name__ == "__main__":
    print("Ready to enforce CloudHSM backup retention and NeverExpires lock")
