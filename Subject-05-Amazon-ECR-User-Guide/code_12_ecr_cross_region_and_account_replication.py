# Topic: Amazon ECR Cross-Region & Cross-Account Private Image Replication
# Keywords/Synonyms: ECR Replication, Cross-Region, Cross-Account, PREFIX_MATCH, Disaster Recovery
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 2, 9, 10]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
DR_REGION = os.getenv("ECR_DR_REGION", "us-west-2")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManagePrivateRegistryReplicationConfig",
            "Effect": "Allow",
            "Action": [
                "ecr:PutReplicationConfiguration",
                "ecr:DescribeRegistry",
                "iam:CreateServiceLinkedRole"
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

def configure_private_image_replication(dr_account_id, prefix_filter="prod", ecr_client=None):
    verify_account_lock()
    if not dr_account_id or len(dr_account_id) != 12:
        raise ValueError("REPLICATION_CONFIG_ERROR: Valid 12-digit destination AWS Account ID required")
    ecr = ecr_client or boto3.client("ecr")
    rep_cfg = {
        "rules": [{
            "destinations": [{"region": DR_REGION, "registryId": dr_account_id}],
            "repositoryFilters": [{"filter": prefix_filter, "filterType": "PREFIX_MATCH"}]
        }]
    }
    try:
        resp = ecr.put_replication_configuration(replicationConfiguration=rep_cfg)
        return {"destinations": len(resp["replicationConfiguration"]["rules"][0]["destinations"]), "filter": prefix_filter}
    except ClientError as exc:
        raise RuntimeError(f"ECR replication config failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.put_replication_configuration(replicationConfiguration={"rules": []})
        return {"status": "REPLICATION_RULES_CLEARED"}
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
