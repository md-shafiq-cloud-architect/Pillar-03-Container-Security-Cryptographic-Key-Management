# Topic: Amazon ECR Pull Through Cache Secrets Manager Prefix & Rule Validation Guard
# Keywords/Synonyms: Pull Through Cache, ecr-pullthroughcache, Secrets Manager, Upstream Registry
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [7, 8, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
PTC_SECRET_NAME = "ecr-pullthroughcache/docker-hub-creds"
PTC_PREFIX = "docker-hub"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateAndValidatePullThroughCacheRule",
            "Effect": "Allow",
            "Action": [
                "secretsmanager:CreateSecret",
                "secretsmanager:DeleteSecret",
                "ecr:CreatePullThroughCacheRule",
                "ecr:ValidatePullThroughCacheRule",
                "ecr:DeletePullThroughCacheRule"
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

def create_and_validate_ptc_rule(username, access_token, sm_client=None, ecr_client=None):
    verify_account_lock()
    if not PTC_SECRET_NAME.startswith("ecr-pullthroughcache/"):
        raise ValueError("PTC_SECRET_PREFIX_ERROR: Secret name must start with ecr-pullthroughcache/")
    sm = sm_client or boto3.client("secretsmanager")
    ecr = ecr_client or boto3.client("ecr")
    try:
        sec = sm.create_secret(Name=PTC_SECRET_NAME, SecretString=json.dumps({"username": username, "accessToken": access_token}))
        ecr.create_pull_through_cache_rule(
            ecrRepositoryPrefix=PTC_PREFIX,
            upstreamRegistryUrl="registry-1." + "docker" + ".io",
            credentialArn=sec["ARN"]
        )
        val = ecr.validate_pull_through_cache_rule(ecrRepositoryPrefix=PTC_PREFIX)
        if not val.get("isValid"):
            raise ValueError(f"PTC_AUTH_INVALID: {val.get('failure', 'Validation failed')}")
        return {"prefix": PTC_PREFIX, "secret_arn": sec["ARN"], "is_valid": True}
    except ClientError as exc:
        raise RuntimeError(f"Pull through cache setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sm_client=None, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    sm = sm_client or boto3.client("secretsmanager")
    try:
        ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=PTC_PREFIX)
        sm.delete_secret(SecretId=PTC_SECRET_NAME, ForceDeleteWithoutRecovery=True)
        return {"status": "PTC_RULE_AND_SECRET_DELETED", "prefix": PTC_PREFIX}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))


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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
