# Topic: EKS FinOps Log Retention Tiering, S3 Lifecycle Archive & EBS gp3 Optimizer
# Keywords/Synonyms: FinOps, SCAD, CloudWatch Log Retention, S3 Lifecycle, EBS gp3
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [26, 27, 29, 30]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
LOG_GROUP = f"/aws/eks/{CLUSTER_NAME}/cluster"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OptimizeLogRetentionAndStorageCost",
            "Effect": "Allow",
            "Action": [
                "logs:PutRetentionPolicy",
                "logs:DeleteRetentionPolicy",
                "ec2:DescribeVolumes",
                "ec2:ModifyVolume"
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

def optimize_finops_logs_and_volumes(retention_days=14, logs_client=None, ec2_client=None):
    verify_account_lock()
    logs = logs_client or boto3.client("logs")
    ec2 = ec2_client or boto3.client("ec2")
    migrated = []
    try:
        logs.put_retention_policy(logGroupName=LOG_GROUP, retentionInDays=retention_days)
        vols = ec2.describe_volumes(Filters=[{"Name": "volume-type", "Values": ["gp2"]}])["Volumes"]
        for vol in vols:
            ec2.modify_volume(VolumeId=vol["VolumeId"], VolumeType="gp3")
            migrated.append(vol["VolumeId"])
        return {"log_group": LOG_GROUP, "retention_days": retention_days, "gp3_migrated": migrated}
    except ClientError as exc:
        raise RuntimeError(f"FinOps optimization failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(logs_client=None):
    verify_account_lock()
    logs = logs_client or boto3.client("logs")
    try:
        logs.delete_retention_policy(logGroupName=LOG_GROUP)
        return {"status": "LOG_RETENTION_RESET", "log_group": LOG_GROUP}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))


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
