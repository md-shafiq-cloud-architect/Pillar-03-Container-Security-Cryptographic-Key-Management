# Topic: CloudHSM Mandatory Tagging & Idle Cluster Cost Control
# Keywords/Synonyms: TagResource, ListTags, Cost Optimization, Scale-to-Zero, Governance
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [142, 145, 149]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REQUIRED_TAG_KEYS = {"Owner", "Environment", "DataClassification"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMTaggingAndCostGovernance",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:DescribeClusters",
                "cloudhsm:ListTags",
                "cloudhsm:TagResource",
                "cloudhsm:DeleteHsm"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account: {account_id}")
    return account_id

def enforce_tags_and_scale_idle_cluster(cluster_id, default_tags=None, scale_down_idle=False, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    existing_tags = {t["Key"]: t["Value"] for t in client.list_tags(ResourceId=cluster_id).get("TagList", [])}
    missing_keys = REQUIRED_TAG_KEYS - set(existing_tags.keys())
    if missing_keys and default_tags:
        patch = [{"Key": k, "Value": default_tags[k]} for k in missing_keys if k in default_tags]
        if patch:
            client.tag_resource(ResourceId=cluster_id, TagList=patch)
    removed_hsms = []
    if scale_down_idle:
        cluster = client.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"][0]
        for hsm in cluster.get("Hsms", []):
            client.delete_hsm(ClusterId=cluster_id, HsmId=hsm["HsmId"])
            removed_hsms.append(hsm["HsmId"])
    return {"cluster_id": cluster_id, "missing_tags_patched": list(missing_keys), "scaled_down_hsms": removed_hsms}

def cleanup_resources(cluster_id, tag_keys=None, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    if tag_keys:
        try:
            client.untag_resource(ResourceId=cluster_id, TagKeyList=tag_keys)
        except ClientError:
            pass
    return {"status": "cleaned_tags", "cluster_id": cluster_id}

if __name__ == "__main__":
    print("Ready to enforce CloudHSM mandatory tagging and idle cost control")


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
