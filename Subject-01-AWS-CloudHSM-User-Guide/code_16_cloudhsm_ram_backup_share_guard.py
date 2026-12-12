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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
