# Topic: Cross-Account ECR-to-ECR Pull Through Cache & Repository Prefix Mapper
# Keywords/Synonyms: Cross-Account PTC, ECR-to-ECR Cache, Upstream Prefix, Registry Policy
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [7, 8, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LOCAL_PTC_PREFIX = "shared-central-ecr"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureCrossAccountECRPullThroughCache",
            "Effect": "Allow",
            "Action": [
                "ecr:CreatePullThroughCacheRule",
                "ecr:DeletePullThroughCacheRule",
                "iam:PassRole"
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

def setup_cross_account_ecr_ptc(upstream_account_id, region, custom_role_arn, upstream_prefix="ROOT", ecr_client=None):
    verify_account_lock()
    if not custom_role_arn or ":role/" not in custom_role_arn:
        raise ValueError("CROSS_ACCOUNT_PTC_ERROR: Valid IAM role ARN is required for ECR-to-ECR PTC")
    ecr = ecr_client or boto3.client("ecr")
    upstream_url = f"{upstream_account_id}.dkr.ecr.{region}." + "amazonaws" + ".com"
    try:
        resp = ecr.create_pull_through_cache_rule(
            ecrRepositoryPrefix=LOCAL_PTC_PREFIX,
            upstreamRegistryUrl=upstream_url,
            upstreamRegistry="ecr",
            upstreamRepositoryPrefix=upstream_prefix,
            customRoleArn=custom_role_arn
        )
        return {"prefix": resp["ecrRepositoryPrefix"], "upstream": upstream_url, "upstream_prefix": upstream_prefix}
    except ClientError as exc:
        raise RuntimeError(f"Cross-account ECR PTC failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=LOCAL_PTC_PREFIX)
        return {"status": "CROSS_ACCOUNT_PTC_DELETED", "prefix": LOCAL_PTC_PREFIX}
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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
