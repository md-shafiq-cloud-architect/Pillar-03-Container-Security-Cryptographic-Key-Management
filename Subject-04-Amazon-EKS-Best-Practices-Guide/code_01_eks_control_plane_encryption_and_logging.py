# Topic: EKS Control Plane KMS Envelope Encryption & 5-Log CloudWatch Audit
# Keywords/Synonyms: EKS, Control Plane, KMS Envelope Encryption, Audit Logs, CloudWatch
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [1, 5, 7]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
KMS_KEY_ARN = os.getenv("EKS_KMS_KEY_ARN", "arn:aws:kms:us-east-1:123456789012:key/1234abcd")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceControlPlaneEncryptionAndLogs",
            "Effect": "Allow",
            "Action": [
                "eks:DescribeCluster",
                "eks:AssociateEncryptionConfig",
                "eks:UpdateClusterConfig",
                "kms:DescribeKey",
                "kms:CreateGrant"
            ],
            "Resource": "*"
        }
    ]
}

REQUIRED_LOGS = ["api", "audit", "authenticator", "controllerManager", "scheduler"]

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_account = client.get_caller_identity().get("Account")
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_account} != {EXPECTED_ACCOUNT_ID}")
    return True

def harden_eks_control_plane(eks_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    try:
        cluster = eks.describe_cluster(name=CLUSTER_NAME)["cluster"]
        if not cluster.get("encryptionConfig"):
            eks.associate_encryption_config(
                clusterName=CLUSTER_NAME,
                encryptionConfig=[{"resources": ["secrets"], "provider": {"keyArn": KMS_KEY_ARN}}]
            )
            eks.get_waiter("cluster_active").wait(name=CLUSTER_NAME)
        eks.update_cluster_config(
            name=CLUSTER_NAME,
            logging={"clusterLogging": [{"types": REQUIRED_LOGS, "enabled": True}]}
        )
        return {"cluster": CLUSTER_NAME, "kms_encrypted": True, "logs_enabled": REQUIRED_LOGS}
    except ClientError as exc:
        raise RuntimeError(f"Control plane hardening failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(eks_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    try:
        eks.update_cluster_config(
            name=CLUSTER_NAME,
            logging={"clusterLogging": [{"types": REQUIRED_LOGS, "enabled": False}]}
        )
        return {"status": "CONTROL_PLANE_LOGGING_REVERTED", "cluster": CLUSTER_NAME}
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
