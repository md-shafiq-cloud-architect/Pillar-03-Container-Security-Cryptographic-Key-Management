# Topic: Cross-Account CloudHSM Backup Sharing via AWS RAM
# Keywords/Synonyms: AWS RAM, Resource Share, Cross-Account Backup, Promote Backup, ARN
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [20, 21, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMRamBackupSharing",
            "Effect": "Allow",
            "Action": [
                "ram:CreateResourceShare",
                "ram:DeleteResourceShare",
                "cloudhsm:DescribeBackups"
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

def share_backup_via_ram(backup_id, target_account_id, region="us-east-1", ram_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if len(target_account_id) != 12 or not target_account_id.isdigit():
        raise ValueError("Target principal must be a valid 12-digit AWS Account ID")
    ram = ram_client or boto3.client("ram", region_name=region)
    backup_arn = f"arn:aws:cloudhsm:{region}:{EXPECTED_ACCOUNT_ID}:backup/{backup_id}"
    resp = ram.create_resource_share(
        name=f"CloudHSM-Backup-Share-{backup_id}",
        resourceArns=[backup_arn],
        principals=[target_account_id],
        allowExternalPrincipals=False
    )
    share = resp["resourceShare"]
    return {"resource_share_arn": share["resourceShareArn"], "backup_arn": backup_arn, "target_account": target_account_id}

def cleanup_resources(resource_share_arn, ram_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ram = ram_client or boto3.client("ram")
    if resource_share_arn:
        try:
            ram.delete_resource_share(resourceShareArn=resource_share_arn)
        except ClientError:
            pass
    return {"status": "cleaned", "resource_share_arn": resource_share_arn}

if __name__ == "__main__":
    print("Ready to share CloudHSM backup via AWS RAM")
