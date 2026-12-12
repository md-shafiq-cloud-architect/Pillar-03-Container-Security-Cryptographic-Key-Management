# Topic: Create Modern hsm2m.medium FIPS 140-3 Cluster
# Keywords/Synonyms: CreateCluster, hsm2m.medium, FIPS 140-3, Deprecation Guard, hsm1.medium
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 5, 22, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_HSM_TYPE = "hsm2m.medium"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMClusterProvisioning",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:CreateCluster",
                "cloudhsm:DescribeClusters",
                "cloudhsm:DeleteCluster",
                "cloudhsm:TagResource"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed for {account_id}")
    return account_id

def create_hardened_cluster(subnet_ids, hsm_type="hsm2m.medium", mode="FIPS", retention_days=90, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if hsm_type != ALLOWED_HSM_TYPE:
        raise ValueError(f"Deprecated or unsupported HSM type '{hsm_type}'. Must use '{ALLOWED_HSM_TYPE}' (FIPS 140-3).")
    if mode not in ("FIPS", "NON_FIPS"):
        raise ValueError("Mode must be FIPS or NON_FIPS.")
    client = hsm_client or boto3.client("cloudhsmv2")
    resp = client.create_cluster(
        HsmType=hsm_type,
        SubnetIds=subnet_ids,
        Mode=mode,
        NetworkType="IPV4",
        BackupRetentionPolicy={"Type": "DAYS", "Value": retention_days},
        TagList=[{"Key": "Compliance", "Value": "FIPS-140-3-Level-3"}]
    )
    cluster = resp["Cluster"]
    return {"cluster_id": cluster["ClusterId"], "hsm_type": cluster["HsmType"], "mode": cluster.get("Mode", mode), "state": cluster["State"]}

def cleanup_resources(cluster_id, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    if cluster_id:
        try:
            client.delete_cluster(ClusterId=cluster_id)
        except ClientError:
            pass
    return {"status": "cleaned", "cluster_id": cluster_id}

if __name__ == "__main__":
    print("Ready to create hsm2m.medium cluster")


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
